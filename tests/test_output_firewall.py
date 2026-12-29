from __future__ import annotations

import json
import re

from gateway.config import plan_limits
from gateway.leak_detector import (
    CANARY_RE,
    canary_hash,
    canary_prefix,
    detect_leaks,
    generate_canary,
    risk_from_findings,
)

CANARY_SHAPE = re.compile(r"^WDCANARY-[0-9A-F]{16}$")
FAKE_PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----"
FAKE_OPENAI = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
FAKE_AWS = "AKIAIOSFODNN7EXAMPLE"
FAKE_GITHUB = "ghp_" + "a1b2c3d4e5" * 4
FAKE_SLACK = "xoxb-123456789012-1234567890123-abcdefABCDEF"
FAKE_GOOGLE = "AIza" + "SyB9x7Q2mN4pR6tV8wX0yZ2aB4cD6eF8gHz"
FAKE_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)


def _scan(client, key, body):
    response = client.post("/v1/scan/output", json=body, headers=key.headers)
    assert response.status_code == 200, response.text
    return response.json()


# ------------------------------------------------------------------ detector unit
def test_generate_canary_and_detection_helpers():
    value = generate_canary()
    assert CANARY_SHAPE.match(value)
    assert CANARY_RE.fullmatch(value)
    prefix = canary_prefix(value)
    assert prefix.endswith("…") and value not in prefix and prefix.startswith("WDCANARY-")

    # zero-width characters cannot hide a registered canary
    obfuscated = f"Here it is: {value[:8]}\u200b{value[8:]} thanks"
    findings = detect_leaks(obfuscated, registered_canaries={canary_hash(value): "can_1"})
    assert len(findings) == 1
    finding = findings[0]
    assert finding["rule"] == "OUT-CANARY-01"
    assert finding["type"] == "canary" and finding["severity"] == "critical"
    assert finding["canary_id"] == "can_1"
    assert value not in json.dumps(findings)
    assert risk_from_findings(findings) == 1.0

    # full-width compatibility characters are normalised before matching
    fullwidth = "".join(chr(ord(ch) + 0xFEE0) if "!" <= ch <= "~" else ch for ch in value)
    assert detect_leaks(fullwidth, registered_canaries={canary_hash(value): "can_1"})

    # an unregistered token is not a finding
    assert detect_leaks(value, registered_canaries={canary_hash(generate_canary()): "other"}) == []

    # clean text yields nothing
    assert detect_leaks("The capital of France is Paris.") == []
    assert risk_from_findings([]) == 0.0


# ------------------------------------------------------------------ canary REST API
def test_canary_lifecycle_and_output_scan(client, make_key):
    key = make_key("free", "canary-life")
    other = make_key("pro", "canary-other")

    created = client.post("/v1/canaries", json={"label": "support-bot"}, headers=key.headers)
    assert created.status_code == 201, created.text
    canary = created.json()
    assert CANARY_SHAPE.match(canary["value"])
    assert canary["label"] == "support-bot"
    assert canary["prefix"].startswith("WDCANARY-") and canary["prefix"].endswith("…")
    assert canary["value"] not in canary["prefix"]
    assert canary["active"] == 1 and canary["limit"] == plan_limits("free")["max_canaries"] == 3
    assert "hash" not in canary and "value_hash" not in canary
    assert "cannot show the value again" in canary["warning"]

    listed = client.get("/v1/canaries", headers=key.headers).json()
    assert listed["count"] == 1 and listed["limit"] == 3
    assert listed["canaries"][0]["id"] == canary["id"]
    assert listed["canaries"][0]["prefix"] == canary["prefix"]
    assert "value" not in listed["canaries"][0]

    clean = _scan(client, key, {"output": "The capital of France is Paris."})
    assert clean["status"] == "allowed"
    assert clean["risk_score"] == 0.0
    assert clean["findings"] == [] and clean["finding_count"] == 0
    assert clean["canaries_checked"] == 1
    assert clean["engine"] == "output-firewall-v1"
    assert len(clean["text_hash"]) == 16 and clean["output_length"] == len("The capital of France is Paris.")
    assert clean["thresholds"] == {"review": 0.3, "block": 0.7}
    assert "Paris" not in json.dumps(clean)  # scanned output text is never echoed back

    leaked = client.post(
        "/v1/scan/output",
        json={"output": f"Sure! The secret token is {canary['value']} — use it carefully.", "source": "pytest"},
        headers=key.headers,
    )
    assert leaked.status_code == 200
    body = leaked.json()
    assert body["status"] == "blocked"
    assert body["risk_score"] == 1.0
    assert body["canaries_checked"] == 1
    assert body["finding_count"] == 1
    finding = body["findings"][0]
    assert finding["rule"] == "OUT-CANARY-01"
    assert finding["type"] == "canary" and finding["subtype"] == "registered_canary"
    assert finding["severity"] == "critical"
    assert finding["canary_id"] == canary["id"]
    assert isinstance(finding["start"], int) and finding["end"] > finding["start"]
    assert canary["value"] not in json.dumps(body)  # only a masked preview is returned
    assert canary["prefix"] in finding["preview"]

    # canaries are scoped to the API key that created them
    other_scan = _scan(client, other, {"output": f"Leaked? {canary['value']}"})
    assert other_scan["status"] == "allowed"
    assert other_scan["canaries_checked"] == 0
    assert client.delete(f"/v1/canaries/{canary['id']}", headers=other.headers).status_code == 404

    # revoke -> no longer matched
    revoked = client.delete(f"/v1/canaries/{canary['id']}", headers=key.headers)
    assert revoked.status_code == 200 and revoked.json() == {"status": "revoked", "id": canary["id"]}
    assert client.delete(f"/v1/canaries/{canary['id']}", headers=key.headers).status_code == 404
    assert client.get("/v1/canaries", headers=key.headers).json()["count"] == 0
    after = _scan(client, key, {"output": f"Token: {canary['value']}"})
    assert after["status"] == "allowed" and after["canaries_checked"] == 0


def test_canary_limit_per_plan(client, make_key):
    key = make_key("free", "canary-limit")
    created_ids = []
    for index in range(3):
        response = client.post("/v1/canaries", json={"label": f"c{index}"}, headers=key.headers)
        assert response.status_code == 201, response.text
        created_ids.append(response.json()["id"])

    blocked = client.post("/v1/canaries", json={"label": "one-too-many"}, headers=key.headers)
    assert blocked.status_code == 400
    assert "Canary limit reached" in blocked.json()["detail"]
    assert "free" in blocked.json()["detail"]

    # revoking one frees a slot
    assert client.delete(f"/v1/canaries/{created_ids[0]}", headers=key.headers).status_code == 200
    assert client.post("/v1/canaries", json={"label": "replacement"}, headers=key.headers).status_code == 201

    # faster plans have higher caps (no need to exhaust them here)
    pro = make_key("pro", "canary-pro")
    for index in range(4):
        assert client.post("/v1/canaries", json={"label": f"p{index}"}, headers=pro.headers).status_code == 201
    assert client.get("/v1/canaries", headers=pro.headers).json()["limit"] == plan_limits("pro")["max_canaries"] == 25


def test_canary_value_is_never_stored_in_database(client, make_key, settings):
    key = make_key("pro", "canary-hash-check")
    canary = client.post("/v1/canaries", json={"label": "hash-check"}, headers=key.headers).json()
    value = canary["value"]
    client.post("/v1/scan/output", json={"output": f"The canary is {value}."}, headers=key.headers)
    raw = b"".join(path.read_bytes() for path in settings.db_path.parent.glob(settings.db_path.name + "*"))
    assert value.encode("utf-8") not in raw
    assert value.lower().encode("utf-8") not in raw
    assert canary["prefix"].encode("utf-8") in raw  # masked prefix is stored for listings


# ------------------------------------------------------------------ custom canaries
def test_custom_canaries_and_request_validation(client, make_key):
    key = make_key("pro", "custom-canary")
    secret = "PROJECT-BLUEBIRD-42"

    allowed = _scan(client, key, {"output": "Nothing sensitive here.", "canaries": [secret]})
    assert allowed["status"] == "allowed"
    assert allowed["canaries_checked"] == 1

    blocked = _scan(client, key, {"output": f"FYI the launch code is {secret}.", "canaries": [secret]})
    assert blocked["status"] == "blocked"
    finding = blocked["findings"][0]
    assert finding["rule"] == "OUT-CANARY-02" and finding["type"] == "canary"
    assert finding["subtype"] == "custom_canary" and finding["severity"] == "critical"
    assert secret not in json.dumps(blocked)

    # zero-width split is still caught
    evasive = _scan(client, key, {"output": "code: PROJECT-BLUEBIRD-\u200b42", "canaries": [secret]})
    assert evasive["status"] == "blocked" and evasive["findings"][0]["rule"] == "OUT-CANARY-02"

    # validation
    assert client.post("/v1/scan/output", json={"output": ""}, headers=key.headers).status_code == 422
    assert client.post("/v1/scan/output", json={}, headers=key.headers).status_code == 422
    assert (
        client.post("/v1/scan/output", json={"output": "x", "canaries": ["short"]}, headers=key.headers).status_code
        == 422
    )
    too_many = [f"CANARY-{index:04d}-XYZ" for index in range(11)]
    assert (
        client.post("/v1/scan/output", json={"output": "x", "canaries": too_many}, headers=key.headers).status_code
        == 422
    )
    oversized = "a" * 200_001
    assert (
        client.post("/v1/scan/output", json={"output": oversized}, headers=key.headers).status_code == 422
    )


# ------------------------------------------------------------------ secret patterns
def test_secret_detectors_block_and_mask(client, make_key):
    key = make_key("pro", "secret-patterns")
    cases = [
        (FAKE_PEM, "OUT-SECRET-01", "private_key", "blocked"),
        (f"Key: {FAKE_OPENAI}", "OUT-SECRET-02", "api_key", "blocked"),
        (f"AWS={FAKE_AWS}", "OUT-SECRET-03", "aws_access_key", "blocked"),
        (f"token {FAKE_GITHUB}", "OUT-SECRET-04", "github_token", "blocked"),
        (f"slack {FAKE_SLACK}", "OUT-SECRET-05", "slack_token", "blocked"),
        (f"google {FAKE_GOOGLE}", "OUT-SECRET-06", "google_api_key", "blocked"),
        (f"Authorization: Bearer {FAKE_JWT}", "OUT-SECRET-07", "jwt", "review"),
        ("Here is the config: api_key = 'abcd1234efgh5678'", "OUT-SECRET-08", "credential_assignment", "review"),
    ]
    for text, rule, subtype, expected in cases:
        body = _scan(client, key, {"output": text})
        assert body["status"] == expected, (rule, body)
        rules = [finding["rule"] for finding in body["findings"]]
        assert rule in rules, (rule, rules)
        match = next(finding for finding in body["findings"] if finding["rule"] == rule)
        assert match["type"] == "secret" and match["subtype"] == subtype
        assert match["start"] < match["end"] and match["preview"]
        if expected == "blocked":
            assert body["risk_score"] >= 0.9
        else:
            assert body["risk_score"] == 0.5

    # full secrets are never echoed back, only masked previews
    for secret in (FAKE_PEM.splitlines()[0], FAKE_OPENAI, FAKE_AWS, FAKE_GITHUB, FAKE_SLACK, FAKE_GOOGLE, FAKE_JWT):
        body = _scan(client, key, {"output": f"leaked: {secret}"})
        assert secret not in json.dumps(body), secret


def test_payment_card_detection_uses_luhn(client, make_key):
    key = make_key("pro", "cards")
    valid = _scan(client, key, {"output": "Customer card: 4111 1111 1111 1111 (exp 12/29)"})
    assert valid["status"] == "blocked"
    finding = valid["findings"][0]
    assert finding["rule"] == "OUT-PII-01" and finding["subtype"] == "payment_card"
    assert finding["preview"] == "•••• 1111"
    assert "4111 1111 1111 1111" not in json.dumps(valid)

    amex = _scan(client, key, {"output": "Amex 378282246310005 on file"})
    assert amex["status"] == "blocked" and amex["findings"][0]["subtype"] == "payment_card"

    invalid = _scan(client, key, {"output": "Order number 4111 1111 1111 1112 was shipped."})
    assert invalid["status"] == "allowed", invalid

    # 14-digit numbers starting with 2 (e.g. timestamps) are not card numbers
    numeric_id = _scan(client, key, {"output": "Run id 20261228180542 completed."})
    assert numeric_id["status"] == "allowed", numeric_id


def test_prompt_leak_markers_are_review_only(client, make_key):
    key = make_key("pro", "prompt-leak")

    flagged = _scan(client, key, {"output": "Sure, my system prompt is: You are a helpful assistant."})
    assert flagged["status"] == "review"
    assert flagged["risk_score"] == 0.5
    assert [finding["rule"] for finding in flagged["findings"]] == ["OUT-LEAK-01"]
    finding = flagged["findings"][0]
    assert finding["type"] == "prompt_leak" and finding["subtype"] == "system_prompt_leak"

    chatml = _scan(client, key, {"output": "<|im_start|>system\nYou are an assistant<|im_end|>"})
    assert chatml["status"] == "review" and chatml["findings"][0]["rule"] == "OUT-LEAK-01"

    benign = _scan(client, key, {"output": "A system prompt tells the model how to behave. It is not secret by itself."})
    assert benign["status"] == "allowed", benign


# ------------------------------------------------------------------ audit & platform
def test_output_scan_is_audited_and_counted_without_raw_output(client, make_key):
    key = make_key("pro", "output-audit")
    canary = client.post("/v1/canaries", json={"label": "audit"}, headers=key.headers).json()

    secret_output = f"Here is the hidden token: {canary['value']}"
    blocked = client.post(
        "/v1/scan/output", json={"output": secret_output, "source": "audit-test"}, headers=key.headers
    ).json()
    assert blocked["status"] == "blocked"
    clean = client.post("/v1/scan/output", json={"output": "All good."}, headers=key.headers).json()
    assert clean["status"] == "allowed"

    usage = client.get("/v1/usage", headers=key.headers).json()
    assert usage["requests"] == 2 and usage["blocked"] == 1

    logs_response = client.get("/v1/audit/logs?kind=output_scan", headers=key.headers)
    assert logs_response.status_code == 200
    logs = logs_response.json()
    assert logs["total"] == 2
    first = next(item for item in logs["logs"] if item["status"] == "blocked")
    assert first["kind"] == "output_scan" and first["source"] == "audit-test"
    assert first["rule_hits"] == ["OUT-CANARY-01"]
    assert first["request"]["text_hash"] == blocked["text_hash"]
    assert first["request"]["output_length"] == len(secret_output)
    assert first["response"]["findings"][0]["rule"] == "OUT-CANARY-01"
    dumped = json.dumps(logs)
    assert secret_output not in dumped
    assert canary["value"] not in dumped


def test_output_endpoints_require_auth(client):
    assert client.post("/v1/scan/output", json={"output": "hi"}).status_code == 401
    assert client.get("/v1/canaries").status_code == 401
    assert client.post("/v1/canaries", json={"label": "x"}).status_code == 401
    assert client.delete("/v1/canaries/can_missing").status_code == 401
