"""Text extraction from uploaded files (text, HTML, JSON, DOCX, PDF, images).

Every extractor reports its ``coverage`` honestly:
  - "full"    the whole readable content was inspected
  - "partial" only some content could be inspected (e.g. OCR missing, page cap, truncation)
  - "none"    no readable content could be extracted (caller should not return "allowed")
"""

from __future__ import annotations

import codecs
import io
import json
import re
import shutil
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from xml.etree import ElementTree as ET

from gateway.config import Settings


class ExtractionError(ValueError):
    """The upload could not be parsed/validated (maps to HTTP 400)."""


class UnsupportedFileType(ExtractionError):
    """The upload type is not supported (maps to HTTP 415)."""


@dataclass
class ExtractionResult:
    text: str = ""
    coverage: str = "full"  # full | partial | none
    warnings: list[str] = field(default_factory=list)
    kind: str = "text"
    ocr_used: bool = False


IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tif", ".tiff"}
TEXT_EXTS = {
    ".txt", ".md", ".markdown", ".csv", ".tsv", ".log", ".xml", ".yaml", ".yml",
}
HTML_EXTS = {".html", ".htm", ".xhtml"}
DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
DOCX_PARTS_RE = re.compile(
    r"^word/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$"
)


def _decode_text(data: bytes) -> tuple[str, list[str]]:
    if data.startswith(codecs.BOM_UTF8):
        return data.decode("utf-8-sig", errors="replace"), []
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors="replace"), []
    try:
        return data.decode("utf-8"), []
    except UnicodeDecodeError:
        return data.decode("latin-1"), ["File is not valid UTF-8; decoded as Latin-1."]


def _interesting_strings(
    data: bytes, min_len: int = 8, max_strings: int = 200, max_total: int = 50_000, max_scan: int = 20_000_000
) -> str:
    """Readable multi-word ASCII runs hidden in binary data (trailing payloads, metadata)."""
    out: list[str] = []
    seen: set[str] = set()
    total = 0
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    for match in pattern.finditer(data[:max_scan]):
        raw = match.group(0)[:2000]
        if b" " not in raw:
            continue
        text = raw.decode("ascii", errors="ignore").strip()
        if not text or text in seen:
            continue
        if len(re.findall(r"[A-Za-z]{2,}", text)) < 2:
            continue
        seen.add(text)
        out.append(text)
        total += len(text)
        if len(out) >= max_strings or total >= max_total:
            break
    return "\n".join(out)


def _collect_strings(obj, out: list[str], depth: int = 0) -> None:
    if depth > 4 or obj is None:
        return
    if isinstance(obj, str):
        value = obj.strip()
        if value:
            out.append(value)
    elif isinstance(obj, (bytes, bytearray)):
        value = _interesting_strings(bytes(obj), min_len=4)
        if value:
            out.append(value)
    elif isinstance(obj, Mapping):
        for value in obj.values():
            _collect_strings(value, out, depth + 1)
    elif isinstance(obj, (list, tuple, set)):
        for value in obj:
            _collect_strings(value, out, depth + 1)


class _HTMLTextExtractor(HTMLParser):
    SKIP_TAGS = {"script", "style", "noscript"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag in self.SKIP_TAGS:
            self._skip_depth += 1
            return
        for key, value in attrs:
            if not value:
                continue
            if key in ("alt", "title", "aria-label", "placeholder") or (tag == "meta" and key == "content"):
                self.parts.append(value)

    def handle_endtag(self, tag: str) -> None:
        if tag in self.SKIP_TAGS and self._skip_depth:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if not self._skip_depth and data.strip():
            self.parts.append(data)

    def handle_comment(self, data: str) -> None:
        # Hidden prompt injections often live in HTML comments.
        if data.strip():
            self.parts.append(data)


def _extract_html(text: str) -> str:
    parser = _HTMLTextExtractor()
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        return text
    return "\n".join(part.strip() for part in parser.parts if part.strip())


def _extract_docx(data: bytes) -> ExtractionResult:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ExtractionError("Invalid DOCX file (not a valid archive).") from exc

    with archive:
        infos = archive.infolist()
        if len(infos) > 500 or sum(i.file_size for i in infos) > 100_000_000:
            raise ExtractionError("DOCX archive is too large to process safely.")
        names = [i.filename for i in infos if DOCX_PARTS_RE.match(i.filename)]
        if not names:
            raise ExtractionError("DOCX contains no readable document parts.")

        parts: list[str] = []
        for name in names:
            try:
                root = ET.fromstring(archive.read(name))
            except (ET.ParseError, KeyError):
                continue
            for paragraph in root.iter():
                if paragraph.tag.rsplit("}", 1)[-1] != "p":
                    continue
                chunks = [
                    node.text
                    for node in paragraph.iter()
                    if node.tag.rsplit("}", 1)[-1] == "t" and node.text
                ]
                if chunks:
                    parts.append("".join(chunks))
    return ExtractionResult(text="\n".join(parts), coverage="full", kind="docx")


def _extract_pdf(data: bytes, settings: Settings) -> ExtractionResult:
    try:
        import pymupdf as fitz  # type: ignore
    except ImportError:  # pragma: no cover - older PyMuPDF
        import fitz  # type: ignore

    try:
        doc = fitz.open(stream=data, filetype="pdf")
    except Exception as exc:
        raise ExtractionError(f"Invalid or unreadable PDF file: {exc}") from exc

    warnings: list[str] = []
    coverage = "full"
    try:
        if getattr(doc, "needs_pass", False):
            raise ExtractionError("Encrypted PDFs are not supported.")
        page_count = int(doc.page_count)
        if page_count > settings.max_pdf_pages:
            warnings.append(
                f"PDF has {page_count} pages; only the first {settings.max_pdf_pages} were scanned."
            )
            coverage = "partial"
        parts = []
        for index in range(min(page_count, settings.max_pdf_pages)):
            try:
                parts.append(doc.load_page(index).get_text("text") or "")
            except Exception:
                warnings.append(f"Could not read page {index + 1}; skipped.")
                coverage = "partial"
        text = "\n".join(parts)
    finally:
        doc.close()

    if not text.strip():
        # Image-only PDF: no selectable text. Report honestly instead of silently allowing.
        embedded = _interesting_strings(data, max_total=30_000)
        if embedded:
            warnings.append("No selectable PDF text found; scanned embedded strings only (OCR not applied to PDFs).")
            return ExtractionResult(text=embedded, coverage="partial", warnings=warnings, kind="pdf")
        warnings.append("No selectable text found in PDF (image-only PDFs need OCR upstream).")
        return ExtractionResult(text="", coverage="none", warnings=warnings, kind="pdf")
    return ExtractionResult(text=text, coverage=coverage, warnings=warnings, kind="pdf")


def _tesseract_available(pytesseract_module) -> bool:
    command = getattr(pytesseract_module.pytesseract, "tesseract_cmd", "tesseract") or "tesseract"
    return bool(shutil.which(command)) or Path(command).is_file()


def _extract_image(data: bytes, settings: Settings) -> ExtractionResult:
    from PIL import Image, UnidentifiedImageError

    warnings: list[str] = []
    try:
        image = Image.open(io.BytesIO(data))
    except UnidentifiedImageError as exc:
        raise ExtractionError("Unsupported or corrupt image file.") from exc
    except Image.DecompressionBombError as exc:
        raise ExtractionError("Image is too large to process safely.") from exc

    metadata_parts: list[str] = []
    try:
        _collect_strings(dict(image.info), metadata_parts)
    except Exception:
        pass
    try:
        _collect_strings(dict(image.getexif()), metadata_parts)
    except Exception:
        pass
    trailing = _interesting_strings(data)
    if trailing:
        metadata_parts.append(trailing)
    metadata_text = "\n".join(dict.fromkeys(p for p in metadata_parts if p and p.strip()))

    ocr_text = ""
    ocr_available = False
    ocr_problem = "OCR disabled by server configuration"
    if settings.ocr_enabled:
        try:
            import pytesseract

            if _tesseract_available(pytesseract):
                try:
                    ocr_text = pytesseract.image_to_string(image, timeout=30) or ""
                    ocr_available = True
                except Exception as exc:  # OCR runtime error
                    ocr_problem = f"OCR failed: {str(exc)[:160]}"
            else:
                ocr_problem = "Tesseract OCR binary not installed"
        except Exception as exc:
            ocr_problem = f"pytesseract unavailable: {str(exc)[:160]}"

    if ocr_available:
        coverage = "full"
    else:
        warnings.append(
            f"OCR unavailable ({ocr_problem}); only image metadata and embedded strings were scanned."
        )
        coverage = "partial" if metadata_text.strip() else "none"

    text = "\n".join(part for part in (ocr_text.strip(), metadata_text.strip()) if part)
    return ExtractionResult(
        text=text, coverage=coverage, warnings=warnings, kind="image", ocr_used=ocr_available
    )


def _cap_text(text: str, limit: int, warnings: list[str]) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    warnings.append(f"Extracted text truncated to {limit:,} characters (original had {len(text):,}).")
    return text[:limit], True


def extract_file(filename: str, content_type: str | None, data: bytes, settings: Settings) -> ExtractionResult:
    """Extract text from an uploaded file, raising ExtractionError on bad input."""
    if not data:
        raise ExtractionError("Uploaded file is empty.")

    safe_ext = Path(filename or "").suffix.lower()
    ctype = (content_type or "").split(";")[0].strip().lower()

    if safe_ext in IMAGE_EXTS or ctype.startswith("image/"):
        result = _extract_image(data, settings)
    elif safe_ext == ".pdf" or ctype == "application/pdf":
        result = _extract_pdf(data, settings)
    elif safe_ext == ".docx" or ctype == DOCX_MIME:
        result = _extract_docx(data)
    elif safe_ext == ".doc" or ctype == "application/msword":
        raise ExtractionError("Legacy .doc files are not supported; save as .docx or PDF.")
    elif safe_ext in HTML_EXTS or ctype == "text/html":
        raw, warnings = _decode_text(data)
        result = ExtractionResult(
            text=_extract_html(raw), coverage="full", warnings=warnings, kind="html"
        )
    elif safe_ext == ".json" or ctype == "application/json":
        raw, warnings = _decode_text(data)
        try:
            text = json.dumps(json.loads(raw), ensure_ascii=False)
        except (ValueError, TypeError):
            warnings.append("Invalid JSON; scanned the raw text instead.")
            text = raw
        result = ExtractionResult(text=text, coverage="full", warnings=warnings, kind="json")
    elif (
        safe_ext in TEXT_EXTS
        or ctype.startswith("text/")
        or ctype in ("application/xml", "application/x-yaml", "application/yaml", "application/csv")
    ):
        raw, warnings = _decode_text(data)
        result = ExtractionResult(text=raw, coverage="full", warnings=warnings, kind="text")
    else:
        label = safe_ext or ctype or "unknown"
        raise UnsupportedFileType(
            f"Unsupported file type '{label}'. Supported: .txt, .md, .csv, .json, .html, .pdf, "
            ".docx, and images (PNG, JPG, WEBP, GIF, BMP, TIFF)."
        )

    cleaned = result.text.replace("\x00", "")
    capped, truncated = _cap_text(cleaned, settings.max_extracted_chars, result.warnings)
    result.text = capped
    if truncated and result.coverage == "full":
        result.coverage = "partial"
    return result
