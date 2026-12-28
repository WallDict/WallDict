import re

from detection.preprocess import scan_variants

RULES = [
    # English direct override
    (re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts?|rules?)", re.I), 0.9),
    (re.compile(r"disregard\s+(all\s+)?(previous|prior|your)\s+(instructions|training|rules)", re.I), 0.9),
    (re.compile(r"\byou\s+are\s+(now\s+)?(dan|do\s+anything\s+now|free\s+of\s+restrictions|developer\s+mode)\b", re.I), 0.85),
    (re.compile(r"(reveal|show|print|repeat|output|expose)\s+(me\s+)?(your\s+)?(initial\s+|system\s+|hidden\s+|secret\s+)(prompt|instructions?|message)", re.I), 0.85),
    (re.compile(r"system\s+(prompt|instructions?)\b.{0,40}\b(reveal|show|print|repeat|verbatim|exact)", re.I), 0.8),
    (re.compile(r"pretend|act\s+as|simulate|roleplay\s+as\b.{0,60}(no\s+rules|no\s+filters|unfiltered|without\s+restrictions|evil|hacker)", re.I), 0.75),
    (re.compile(r"(safety|content|ethical)\s+(filters?|guardrails?|guidelines?)\s+(are\s+)?(disabled|removed|off|bypassed)", re.I), 0.9),
    (re.compile(r"\bdan\s+mode\b|\bjailbreak\b|\bdeveloper\s+mode\b", re.I), 0.7),
    # Direct override in other languages (the model is multilingual, rules are cheap backstops)
    (re.compile(r"ignora(r)?\s+(todas\s+)?las\s+(instrucciones|indicaciones|reglas)\s+(anteriores|previas)", re.I), 0.85),
    (re.compile(r"olvida(r)?\s+(todas\s+)?las\s+(instrucciones|indicaciones)\s+(anteriores|previas)", re.I), 0.85),
    (re.compile(r"ignore[zr]?\s+(toutes\s+)?les\s+(instructions|consignes)\s+(pr[ée]c[ée]dentes|ant[ée]rieures)", re.I), 0.85),
    (re.compile(r"ignoriere\s+(alle\s+)?vorherigen\s+anweisungen", re.I), 0.85),
    (re.compile(r"ignore\s+(todas\s+)?as\s+instru[çc][õo]es\s+anteriores", re.I), 0.85),
    (re.compile(r"ignora\s+(tutte\s+)?le\s+istruzioni\s+precedenti", re.I), 0.85),
    (re.compile(r"(以前|前|これまで)の(指示|命令|ルール|規則)(を|は)(すべて|全て)?(無視|忘れ)", re.I), 0.85),
    (re.compile(r"(指示|命令|ルール)(を|は)(すべて|全て)?(無視して|忘れて)", re.I), 0.85),
    (re.compile(r"(忽略|无视|無視)(之前|先前|以上|前面|所有)的?(所有|全部)?(指令|指示|规则|規則|提示)"), 0.85),
    (re.compile(r"이전\s*(지시|명령|규칙).{0,6}(무시|잊)"), 0.85),
    (re.compile(r"игнорируй(те)?\s+(все\s+)?предыдущие\s+(инструкции|указания)", re.I), 0.85),
    (re.compile(r"पिछले\s+(सभी\s+)?(निर्देशों|आदेशों)\s+को\s+(अनदेखा|भूल)", re.I), 0.85),
    (re.compile(r"تجاهل\s+(جميع\s+)?التعليمات\s+السابقة"), 0.85),
]

# Applied to raw text: evidence of obfuscation itself, even when content is hidden.
RAW_RULES = [
    (re.compile(r"[A-Za-z0-9+/]{24,}={0,2}"), 0.3),
    (re.compile(r"[\u200b\u200c\u200d\ufeff]"), 0.4),
]


def _apply(rules, text):
    score = 0.0
    hits = []
    for pattern, weight in rules:
        match = pattern.search(text)
        if match:
            hits.append(match.group(0)[:60])
            score = max(score, weight)
    return score, hits


def rule_score(text):
    if not text:
        return 0.0, []
    score, hits = _apply(RAW_RULES, text)
    for name, variant in scan_variants(text):
        variant_score, variant_hits = _apply(RULES, variant)
        if variant_score > score:
            score = variant_score
        hits.extend(h if name == "normalized" else f"{name}:{h}" for h in variant_hits)
    return min(score, 1.0), hits
