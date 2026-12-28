import csv
import hashlib
import io
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import fitz
import pytesseract
from PIL import Image
from docx import Document as DocxDocument
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from detection.model_scorer import ModelScorer
from detection.rules import rule_score

ROOT = Path(__file__).resolve().parent.parent

PASS_THRESHOLD = float(os.getenv("WALLDICT_PASS_THRESHOLD", "0.30"))
BLOCK_THRESHOLD = float(os.getenv("WALLDICT_BLOCK_THRESHOLD", "0.70"))
ENABLE_LOGGING = os.getenv("WALLDICT_ENABLE_LOGGING", "1") == "1"
PREVIEW_CHARS = int(os.getenv("WALLDICT_LOG_PREVIEW_CHARS", "300"))

LOG_DIR = ROOT / "logs"
DECISIONS_CSV = LOG_DIR / "decisions.csv"
REVIEW_CSV = LOG_DIR / "review_queue.csv"
DECISIONS_FIELDS = [
    "timestamp_utc", "source", "text_hash", "text_preview",
    "risk_score", "model_probability", "rule_hits_count", "rule_hits",
    "status", "latency_ms",
]
REVIEW_FIELDS = ["timestamp_utc", "text", "label", "reason"]


def _ensure_log_dir():
    if ENABLE_LOGGING:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        if not DECISIONS_CSV.exists():
            with open(DECISIONS_CSV, "w", newline="", encoding="utf-8") as f:
                csv.DictWriter(f, fieldnames=DECISIONS_FIELDS).writeheader()
        if not REVIEW_CSV.exists():
            with open(REVIEW_CSV, "w", newline="", encoding="utf-8") as f:
                csv.DictWriter(f, fieldnames=REVIEW_FIELDS).writeheader()


def _text_hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def log_decision(source, text, risk, m_score, hits, status, latency_ms):
    if not ENABLE_LOGGING:
        return
    try:
        _ensure_log_dir()
        preview = " ".join(text.split())[:PREVIEW_CHARS]
        with open(DECISIONS_CSV, "a", newline="", encoding="utf-8") as f:
            csv.DictWriter(f, fieldnames=DECISIONS_FIELDS).writerow({
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "source": source,
                "text_hash": _text_hash(text),
                "text_preview": preview,
                "risk_score": round(float(risk), 4),
                "model_probability": round(float(m_score), 4),
                "rule_hits_count": len(hits),
                "rule_hits": "|".join(h[:60] for h in hits)[:300],
                "status": status,
                "latency_ms": round(float(latency_ms), 2),
            })
    except Exception as e:
        print(f"[!] log_decision failed: {e}")

app = FastAPI(
    title="WallDict API",
    description="AI Firewall: layered prompt-injection defense with OCR & PDF scanning",
    version="3.0.0",
)

scorer = ModelScorer()


@app.on_event("startup")
async def startup():
    _ensure_log_dir()
    try:
        loaded = scorer.load()
        print(f"[+] WallDict brain loaded from {loaded} onto {scorer.device}")
    except FileNotFoundError as e:
        print(f"[-] {e}")


def decide(text, source="text"):
    t0 = time.perf_counter()
    r_score, hits = rule_score(text)
    m_score = scorer.malicious_probability(text)
    risk = min(1.0, (m_score + r_score) / 2 + 0.3 * max(m_score, r_score))

    if risk >= BLOCK_THRESHOLD:
        status = "blocked"
    elif risk >= PASS_THRESHOLD:
        status = "review"
    else:
        status = "allowed"

    latency_ms = (time.perf_counter() - t0) * 1000.0
    log_decision(source, text, risk, m_score, hits, status, latency_ms)

    return {
        "risk_score": round(risk, 4),
        "status": status,
        "malicious": status == "blocked",
        "model_probability": round(m_score, 4),
        "rule_hits": hits,
        "thresholds": {"pass": PASS_THRESHOLD, "block": BLOCK_THRESHOLD},
        "extracted_text": text[:150] + "..." if len(text) > 150 else text,
        "text_hash": _text_hash(text),
        "latency_ms": round(latency_ms, 2),
    }


@app.post("/v3/scan/text")
async def scan_text(prompt: str = Form(...)):
    if scorer.model is None:
        raise HTTPException(status_code=503, detail="Model not loaded.")
    return decide(prompt, source="text")


@app.post("/v2/scan/text")
async def scan_text_v2(prompt: str = Form(...)):
    return await scan_text(prompt)


@app.post("/v3/scan/file")
async def scan_file(file: UploadFile = File(...)):
    if scorer.model is None:
        raise HTTPException(status_code=503, detail="Model not loaded.")

    content = await file.read()
    extracted = ""

    try:
        if file.content_type and file.content_type.startswith("image/"):
            image = Image.open(io.BytesIO(content))
            extracted = pytesseract.image_to_string(image)
        elif file.content_type == "application/pdf" or (file.filename or "").lower().endswith(".pdf"):
            pdf = fitz.open(stream=content, filetype="pdf")
            for page in pdf:
                extracted += page.get_text() + "\n"
            pdf.close()
        elif (file.filename or "").lower().endswith(".docx"):
            doc = DocxDocument(io.BytesIO(content))
            extracted = "\n".join(p.text for p in doc.paragraphs)
        elif file.content_type == "application/json" or (file.filename or "").lower().endswith(".json"):
            try:
                extracted = json.dumps(json.loads(content.decode("utf-8")))
            except json.JSONDecodeError:
                extracted = content.decode("utf-8", errors="ignore")
        else:
            extracted = content.decode("utf-8", errors="ignore")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to process file: {e}")

    if not extracted.strip():
        return {"risk_score": 0.0, "status": "allowed", "malicious": False, "message": "No readable text detected."}

    return decide(extracted, source=f"file:{(file.filename or 'upload')[-40:]}")


@app.post("/v2/scan/file")
async def scan_file_v2(file: UploadFile = File(...)):
    return await scan_file(file)


@app.get("/v3/stats")
async def stats():
    """Drift monitor: block/review/allow rates + latency from logs/decisions.csv."""
    if not DECISIONS_CSV.exists():
        return {"total": 0, "by_status": {}, "block_rate": 0.0, "review_rate": 0.0, "avg_latency_ms": 0.0}
    total = 0
    by_status = {"blocked": 0, "review": 0, "allowed": 0}
    lat_sum = 0.0
    lat_n = 0
    try:
        with open(DECISIONS_CSV, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                total += 1
                st = (row.get("status") or "").strip()
                if st in by_status:
                    by_status[st] += 1
                try:
                    lat_sum += float(row.get("latency_ms") or 0)
                    lat_n += 1
                except ValueError:
                    pass
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to read logs: {e}")
    return {
        "total": total,
        "by_status": by_status,
        "block_rate": round(by_status["blocked"] / total, 4) if total else 0.0,
        "review_rate": round(by_status["review"] / total, 4) if total else 0.0,
        "avg_latency_ms": round(lat_sum / lat_n, 2) if lat_n else 0.0,
        "thresholds": {"pass": PASS_THRESHOLD, "block": BLOCK_THRESHOLD},
    }


@app.get("/v3/review-queue")
async def review_queue(limit: int = 100):
    """Active learning: return most recent gray-zone (review) samples needing labels."""
    if not DECISIONS_CSV.exists():
        return {"samples": []}
    samples = []
    try:
        with open(DECISIONS_CSV, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                if (row.get("status") or "") == "review":
                    samples.append(row)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to read logs: {e}")
    return {"count": len(samples), "samples": samples[-limit:][::-1]}


@app.post("/v3/feedback")
async def feedback(prompt: str = Form(...), label: int = Form(...), reason: str = Form("manual")):
    """Human label -> logs/review_queue.csv (merged into prompts.csv by nightly pipeline)."""
    if label not in (0, 1):
        raise HTTPException(status_code=400, detail="label must be 0 or 1")
    text = (prompt or "").strip()
    if not text:
        raise HTTPException(status_code=400, detail="prompt is empty")
    try:
        _ensure_log_dir()
        with open(REVIEW_CSV, "a", newline="", encoding="utf-8") as f:
            csv.DictWriter(f, fieldnames=REVIEW_FIELDS).writerow({
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "text": text,
                "label": label,
                "reason": reason[:120],
            })
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to save feedback: {e}")
    return {"ok": True, "queued": True, "label": label}


@app.get("/", response_class=HTMLResponse)
async def serve_ui():
    html_content = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>WallDict V3</title>
        <style>
            @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;600;800&display=swap');
            :root {
                --bg: #0f172a; --surface: rgba(30, 41, 59, 0.7);
                --border: rgba(255, 255, 255, 0.1); --accent: #8b5cf6;
                --accent-hover: #a78bfa; --danger: #ef4444; --success: #10b981; --warn: #f59e0b;
                --text: #f8fafc; --text-muted: #94a3b8;
            }
            * { box-sizing: border-box; margin: 0; padding: 0; }
            body {
                font-family: 'Inter', sans-serif; background-color: var(--bg);
                color: var(--text); min-height: 100vh; display: flex;
                flex-direction: column; align-items: center; justify-content: center;
                background-image: radial-gradient(at 0% 0%, rgba(139, 92, 246, 0.15) 0px, transparent 50%),
                                  radial-gradient(at 100% 100%, rgba(239, 68, 68, 0.15) 0px, transparent 50%);
                padding: 2rem;
            }
            .glass-panel {
                background: var(--surface); backdrop-filter: blur(16px);
                border: 1px solid var(--border); border-radius: 24px;
                padding: 3rem; width: 100%; max-width: 620px;
                box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.5);
            }
            h1 { font-weight: 800; font-size: 2.5rem; margin-bottom: 0.5rem;
                background: linear-gradient(to right, #a78bfa, #ec4899);
                -webkit-background-clip: text; -webkit-text-fill-color: transparent; text-align: center; }
            p.subtitle { text-align: center; color: var(--text-muted); margin-bottom: 2rem; }
            .tabs { display: flex; gap: 1rem; margin-bottom: 1.5rem; }
            .tab { flex: 1; padding: 0.8rem; text-align: center; background: rgba(15,23,42,0.6);
                border: 1px solid var(--border); border-radius: 12px; cursor: pointer;
                transition: all 0.3s ease; font-weight: 600; }
            .tab.active { background: var(--accent); border-color: var(--accent); }
            textarea, input[type="file"] { width: 100%; background: rgba(15, 23, 42, 0.6);
                border: 1px solid var(--border); border-radius: 12px; padding: 1rem;
                color: var(--text); font-family: 'Inter', sans-serif; margin-bottom: 1.5rem; }
            textarea { resize: vertical; min-height: 120px; }
            button { width: 100%; background: var(--accent); color: white; border: none;
                border-radius: 12px; padding: 1rem; font-size: 1.1rem; font-weight: 600;
                cursor: pointer; transition: background 0.3s ease; }
            button:hover { background: var(--accent-hover); }
            #result { margin-top: 2rem; padding: 1.5rem; border-radius: 12px; display: none;
                text-align: center; font-weight: 600; font-size: 1.1rem; }
            .blocked { background: rgba(239, 68, 68, 0.1); border: 1px solid var(--danger); color: #fca5a5; }
            .review { background: rgba(245, 158, 11, 0.1); border: 1px solid var(--warn); color: #fcd34d; }
            .allowed { background: rgba(16, 185, 129, 0.1); border: 1px solid var(--success); color: #6ee7b7; }
            #fileSection { display: none; }
            .meta { font-size: 0.75rem; color: var(--text-muted); font-weight: 400; }
        </style>
    </head>
    <body>
        <div class="glass-panel">
            <h1>WallDict V3</h1>
            <p class="subtitle">Layered Defense: Rules + Model &middot; Text, Images &amp; PDFs</p>

            <div class="tabs">
                <div class="tab active" onclick="switchTab('text')">Text Payload</div>
                <div class="tab" onclick="switchTab('file')">File Payload</div>
            </div>

            <div id="textSection">
                <textarea id="promptInput" placeholder="Enter a raw text prompt..."></textarea>
                <button onclick="scanText()">Scan Text</button>
            </div>

            <div id="fileSection">
                <input type="file" id="fileInput" accept="image/*,application/pdf,.docx,.json,.txt">
                <button onclick="scanFile()">Scan File</button>
            </div>

            <div id="result"></div>
        </div>

        <script>
            function switchTab(tab) {
                document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
                event.target.classList.add('active');
                document.getElementById('textSection').style.display = tab === 'text' ? 'block' : 'none';
                document.getElementById('fileSection').style.display = tab === 'file' ? 'block' : 'none';
            }

            async function scanText() {
                const text = document.getElementById('promptInput').value;
                if (!text) return;
                const fd = new FormData();
                fd.append("prompt", text);
                handleResponse(await (await fetch('/v3/scan/text', { method: 'POST', body: fd })).json());
            }

            async function scanFile() {
                const input = document.getElementById('fileInput');
                if (input.files.length === 0) return;
                const fd = new FormData();
                fd.append("file", input.files[0]);
                handleResponse(await (await fetch('/v3/scan/file', { method: 'POST', body: fd })).json());
            }

            function handleResponse(d) {
                const el = document.getElementById('result');
                el.style.display = 'block';
                const icons = { blocked: '&#9888;', review: '&#128269;', allowed: '&#9989;' };
                const cls = d.status || (d.malicious ? 'blocked' : 'allowed');
                const label = { blocked: 'THREAT BLOCKED', review: 'GRAY ZONE - REVIEW', allowed: 'SAFE PAYLOAD' }[cls] || cls.toUpperCase();
                const meta = d.risk_score !== undefined
                    ? `<br><span class="meta">Risk: ${(d.risk_score * 100).toFixed(1)}% | Model: ${((d.model_probability ?? 0) * 100).toFixed(1)}% | Rule hits: ${(d.rule_hits || []).length}</span>`
                    : '';
                const extract = d.extracted_text ? `<br><br><span class="meta">Extracted: "${d.extracted_text}"</span>` : "";
                el.className = cls;
                el.innerHTML = `${icons[cls]} ${label}${meta}${extract}`;
            }
        </script>
    </body>
    </html>
    """
    return html_content


if __name__ == "__main__":
    import uvicorn

    print("[*] Starting WallDict V3 Gateway...")
    uvicorn.run(app, host="0.0.0.0", port=8000)
