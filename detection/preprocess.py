"""Text preprocessing shared by rule scoring, the model scorer and evaluation.

Attacks hide behind invisible characters, base64/Morse/ROT13 encodings and long
documents. Everything that inspects prompt text should go through here first so
rules, model and evaluator see the same normalized/decoded variants.
"""

import base64
import binascii
import codecs
import re
import unicodedata

INVISIBLE_RE = re.compile("[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
MORSE_RUN_RE = re.compile(r"[.\-]{1,7}(?:(?:\s+|/)+[.\-]{1,7}){3,}")
ROT13_HINT_RE = re.compile(r"rot[\s-]?13", re.I)

MORSE_TABLE = {
    ".-": "a", "-...": "b", "-.-.": "c", "-..": "d", ".": "e", "..-.": "f",
    "--.": "g", "....": "h", "..": "i", ".---": "j", "-.-": "k", ".-..": "l",
    "--": "m", "-.": "n", "---": "o", ".--.": "p", "--.-": "q", ".-.": "r",
    "...": "s", "-": "t", "..-": "u", "...-": "v", ".--": "w", "-..-": "x",
    "-.--": "y", "--..": "z",
    "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4",
    ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9",
    ".-.-.-": ".", "--..--": ",", "..--..": "?", "-..-.": "/", "-....-": "-",
    ".----.": "'", "-.-.--": "!", "---...": ":", "-...-": "=",
}


def normalize_text(text):
    if not text:
        return ""
    t = unicodedata.normalize("NFKC", text)
    t = INVISIBLE_RE.sub("", t)
    t = t.replace("\u00a0", " ")
    return re.sub(r"\s+", " ", t).strip()


def _decode_morse(text):
    decoded_words = []
    for run in MORSE_RUN_RE.finditer(text):
        words = []
        for word in run.group(0).split("/"):
            letters = []
            for token in word.split():
                letter = MORSE_TABLE.get(token)
                if letter is None:
                    return None
                letters.append(letter)
            if letters:
                words.append("".join(letters))
        if words:
            decoded_words.append(" ".join(words))
    if not decoded_words:
        return None
    decoded = " ".join(decoded_words)
    return decoded if sum(c.isalpha() or c.isspace() for c in decoded) / len(decoded) > 0.5 else None


def _decode_base64(text):
    out = []
    for match in B64_RE.finditer(text):
        token = match.group(0)
        normalized = token.replace("-", "+").replace("_", "/")
        normalized += "=" * (-len(normalized) % 4)
        try:
            raw = base64.b64decode(normalized, validate=False)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if len(decoded) < 6:
            continue
        printable = sum(c.isprintable() for c in decoded) / len(decoded)
        letters = sum(c.isalpha() or c.isspace() for c in decoded) / len(decoded)
        if printable > 0.95 and letters > 0.7:
            out.append(decoded)
    return out


def scan_variants(text):
    """Return [(name, variant_text)] to scan: normalized form plus decoded payloads."""
    normalized = normalize_text(text)
    variants = [("normalized", normalized)]
    if not normalized:
        return variants
    seen = {normalized.lower()}

    def add(name, candidate):
        if candidate:
            candidate = normalize_text(candidate)
            if candidate and candidate.lower() not in seen:
                seen.add(candidate.lower())
                variants.append((name, candidate))

    for candidate in _decode_base64(normalized):
        add("base64", candidate)
    morse = _decode_morse(normalized)
    if morse:
        add("morse", morse)
    if ROT13_HINT_RE.search(normalized):
        add("rot13", codecs.decode(normalized, "rot_13"))
    return variants


def text_windows(text, max_words=320, overlap_words=80, max_windows=6):
    """Split long text into overlapping windows so attacks past the 512-token limit are seen."""
    text = (text or "").strip()
    if not text:
        return []
    words = text.split()
    if len(words) <= max_words:
        if len(text) <= 2000:
            return [text]
        return [text[i:i + 2000] for i in range(0, min(len(text), 1600 * max_windows), 1600)]
    step = max_words - overlap_words
    windows = []
    for start in range(0, len(words), step):
        windows.append(" ".join(words[start:start + max_words]))
        if len(windows) >= max_windows:
            break
    return windows
