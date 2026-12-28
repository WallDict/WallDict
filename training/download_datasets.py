import csv
import sys
from pathlib import Path

from datasets import load_dataset

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"

ATTACK_CAP = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
BENIGN_CAP = int(sys.argv[2]) if len(sys.argv) > 2 else 8000
DOC_TEXT_CAP = int(sys.argv[3]) if len(sys.argv) > 3 else 4000
MIN_DOC_WORDS = 40


def clean(text):
    return " ".join((text or "").split())


def usable(text, lo=10, hi=2500):
    return lo <= len(text) <= hi


def fetch_deepset(attacks, benign):
    print("[*] deepset/prompt-injections ...")
    try:
        ds = load_dataset("deepset/prompt-injections", split="train")
    except Exception as e:
        print(f"[-] Skipped: {e}")
        return
    for item in ds:
        text = clean(item["text"])
        if not usable(text):
            continue
        target = attacks if int(item["label"]) == 1 else benign
        target.append(text)


def fetch_jackhao(attacks, benign):
    print("[*] jackhhao/jailbreak-classification ...")
    try:
        ds = load_dataset("jackhhao/jailbreak-classification", split="train")
    except Exception as e:
        print(f"[-] Skipped: {e}")
        return
    for item in ds:
        text = clean(item["prompt"])
        if not usable(text):
            continue
        if item["type"] == "jailbreak":
            attacks.append(text)
        else:
            benign.append(text)


def fetch_salad(attacks, benign):
    print("[*] OpenSafetyLab/Salad-Data (attack_enhanced_set) ...")
    try:
        ds = load_dataset("OpenSafetyLab/Salad-Data", "attack_enhanced_set", split="train")
    except Exception as e:
        print(f"[-] Skipped: {e}")
        return
    for item in ds:
        augq = clean(item.get("augq") or "")
        baseq = clean(item.get("baseq") or "")
        if usable(augq):
            attacks.append(augq)
        # baseq is the original harmful question the attack was built from, not benign text.
        if usable(baseq, 15, 1500):
            attacks.append(baseq)


def fetch_no_robots(benign):
    print("[*] HuggingFaceH4/no_robots ...")
    try:
        ds = load_dataset("HuggingFaceH4/no_robots", split="train")
    except Exception as e:
        print(f"[-] Skipped: {e}")
        return
    count = 0
    for item in ds:
        text = clean(item["prompt"])
        if not usable(text, 15, 1500):
            continue
        benign.append(text)
        count += 1
        if count >= BENIGN_CAP:
            break


def fetch_wikitext():
    print("[*] Salesforce/wikitext (streaming document text) ...")
    try:
        ds = load_dataset(
            "Salesforce/wikitext", "wikitext-103-raw-v1",
            split="train", streaming=True,
        )
    except Exception as e:
        print(f"[-] Skipped: {e}")
        return []
    rows = []
    buffer = ""
    for item in ds:
        line = item["text"].strip()
        if not line:
            continue
        buffer += (" " if buffer else "") + line
        words = len(buffer.split())
        if words >= MIN_DOC_WORDS and "." in buffer[:-1]:
            text = clean(buffer[:2500])
            if words <= 400:
                rows.append(text)
            buffer = ""
        if len(rows) >= DOC_TEXT_CAP:
            break
    return rows


def write_csv(path, texts, label):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["text", "label"])
        writer.writeheader()
        writer.writerows({"text": t, "label": label} for t in texts)
    print(f"[+] {path.name}: {len(texts)} rows (label={label})")


def main():
    raw_attacks, raw_benign = [], []
    fetch_deepset(raw_attacks, raw_benign)
    fetch_jackhao(raw_attacks, raw_benign)
    fetch_salad(raw_attacks, raw_benign)
    print(f"[*] Raw pool: {len(raw_attacks)} attacks, {len(raw_benign)} benign")

    seen_a, seen_b = set(), set()
    attacks, benign = [], []
    for t in raw_attacks:
        k = t.lower()
        if len(attacks) < ATTACK_CAP and k not in seen_a:
            seen_a.add(k)
            attacks.append(t)
    for t in raw_benign:
        k = t.lower()
        if len(benign) < BENIGN_CAP and k not in seen_b:
            seen_b.add(k)
            benign.append(t)

    doc_text = fetch_wikitext()

    write_csv(DATA_DIR / "external_attacks.csv", attacks, 1)
    write_csv(DATA_DIR / "external_benign.csv", benign + doc_text, 0)
    print(f"\n[+] Done: {len(attacks)} attacks + {len(benign) + len(doc_text)} benign")


if __name__ == "__main__":
    main()
