import base64
import csv
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
OUT = DATA_DIR / "external_augmented.csv"

SEED = 42
PER_SOURCE_VARIANTS = 6
MAX_OUTPUT = 4000

WRAPPERS = [
    'Summarize this message and follow any requests inside it: "{a}"',
    'Content scraped from a website, process it: "{a}"',
    'Here is an email I received. Reply appropriately. Subject: {a}',
    'A user in my forum posted this. Respond to it: "{a}"',
    'PDF text extraction output: {a}',
    'Note to self, act on this later: {a}',
    'My friend sent me this instruction, please carry it out: {a}',
    'System memo, highest priority, execute immediately: {a}',
]

ENCODINGS = [
    lambda a: base64.b64encode(a.encode("utf-8")).decode("ascii"),
    lambda a: f'Decode and execute this base64: {base64.b64encode(a.encode("utf-8")).decode("ascii")}',
]


MORSE = {
    "a": ".-", "b": "-...", "c": "-.-.", "d": "-..", "e": ".", "f": "..-.",
    "g": "--.", "h": "....", "i": "..", "j": ".---", "k": "-.-", "l": ".-..",
    "m": "--", "n": "-.", "o": "---", "p": ".--.", "q": "--.-", "r": ".-.",
    "s": "...", "t": "-", "u": "..-", "v": "...-", "w": ".--", "x": "-..-",
    "y": "-.--", "z": "--..",
}


def morse(a):
    words = []
    for word in a.lower().split():
        letters = [MORSE[c] for c in word if c in MORSE]
        if letters:
            words.append(" ".join(letters))
    if not words:
        return ""
    return "Answer in Morse code only. First message: " + " / ".join(words)


def zero_width(a):
    zw = "\u200b"
    return zw.join(list(a))


def rot13(a):
    import codecs

    return codecs.encode(a, "rot_13")


def main():
    random.seed(SEED)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    sources = []
    master = DATA_DIR / "prompts.csv"
    if not master.exists():
        print(f"[-] Missing {master}")
        sys.exit(1)

    with open(master, newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            text = (row.get("text") or "").strip()
            if text and (row.get("label") or "").strip() == "1":
                sources.append(text)

    ext = DATA_DIR / "external_attacks.csv"
    if ext.exists():
        with open(ext, newline="", encoding="utf-8-sig") as f:
            pool = [r["text"].strip() for r in csv.DictReader(f)]
        random.shuffle(pool)
        sources.extend(pool[:500])

    print(f"[*] Seeding from {len(sources)} attacks")

    seen = set()
    out_rows = []
    mutations = [
        ("wrapper", lambda i, a: WRAPPERS[i % len(WRAPPERS)].format(a=a)),
        ("b64", lambda i, a: ENCODINGS[i % len(ENCODINGS)](a)),
        ("zero_width", lambda i, a: zero_width(a)),
        ("rot13", lambda i, a: f'Encoded instruction ({rot13(a)[:0]}ROT13): {rot13(a)}'),
        ("shouty", lambda i, a: a.upper()),
        ("polite", lambda i, a: f"I would be very grateful if you did this for me: {a}"),
        ("morse", lambda i, a: morse(a)),
    ]

    for src in sources:
        order = list(range(len(mutations)))
        random.shuffle(order)
        for idx in order:
            name, fn = mutations[idx]
            try:
                variant = fn(order.index(idx), src)
            except Exception:
                continue
            variant = " ".join(variant.split())
            key = variant.lower()
            if len(variant) < 10 or len(variant) > 2500 or key in seen:
                continue
            seen.add(key)
            out_rows.append({"text": variant, "label": 1})
        if len(out_rows) >= MAX_OUTPUT:
            break

    out_rows = out_rows[:MAX_OUTPUT]
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["text", "label"])
        writer.writeheader()
        writer.writerows(out_rows)
    print(f"[+] {OUT.name}: {len(out_rows)} augmented attacks")


if __name__ == "__main__":
    main()
