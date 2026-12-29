from __future__ import annotations

import os
import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gateway.config import Settings  # noqa: E402
from gateway.multimodal_gateway import create_app  # noqa: E402

ADMIN_KEY = "test-admin-key"


@pytest.fixture(scope="session")
def settings(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("walldict")
    base = Settings.from_env()
    return replace(
        base,
        db_path=tmp / "test.db",
        log_dir=tmp / "logs",
        enable_logging=False,
        admin_key=ADMIN_KEY,
        device="cpu",
        ocr_enabled=False,
        rate_limit_enabled=True,
    )


@pytest.fixture(scope="session")
def app(settings):
    return create_app(settings)


@pytest.fixture(scope="session")
def client(app):
    # Entering the context triggers lifespan -> loads the newest model in models/manifest.json once.
    with TestClient(app) as test_client:
        if not app.state.scans.model_loaded and os.getenv("WALLDICT_ALLOW_MISSING_MODEL") == "1":
            pytest.skip(
                "Model weights are not available in this checkout. Run "
                "`python scripts/fetch_model.py --repo <hf-repo>` (see docs/OPEN_SOURCE.md) "
                "to enable the model-dependent tests."
            )
        yield test_client


@pytest.fixture(scope="session")
def admin_headers():
    return {"X-Admin-Key": ADMIN_KEY}


@pytest.fixture
def make_key(client, admin_headers):
    def _make(plan: str = "pro", name: str = "pytest"):
        response = client.post(
            "/v1/admin/keys", json={"name": name, "plan": plan}, headers=admin_headers
        )
        assert response.status_code == 201, response.text
        data = response.json()
        return SimpleNamespace(
            key=data["key"],
            id=data["id"],
            plan=plan,
            headers={"X-API-Key": data["key"]},
            raw=data,
        )

    return _make
