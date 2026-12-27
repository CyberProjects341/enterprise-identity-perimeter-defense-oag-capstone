import pytest
from app.oag_simulator import app
from scripts.check_oag_patch import audit_inventory


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


def test_non_admin_denied(client):
    res = client.post(
        "/admin/config",
        json={"field": "upstream_host", "value": "app.internal"},
        headers={"X-OAG-Role": "user", "X-OAG-User": "bob", "X-OAG-Version": "2026.9.1"},
    )
    assert res.status_code == 403


def test_legacy_version_flags_cve(client):
    res = client.post(
        "/admin/config",
        json={"field": "upstream_host", "value": "app.internal; whoami"},
        headers={"X-OAG-Role": "admin", "X-OAG-User": "admin1", "X-OAG-Version": "2026.9.1"},
    )
    assert res.status_code == 200
    assert "CVE-2026-115547" in res.get_json()["warning"]


def test_patched_version_blocks_crafted_input(client):
    res = client.post(
        "/admin/config",
        json={"field": "upstream_host", "value": "app.internal; whoami"},
        headers={"X-OAG-Role": "admin", "X-OAG-User": "admin1", "X-OAG-Version": "2026.10.2"},
    )
    assert res.status_code == 400


def test_patched_version_accepts_valid_input(client):
    res = client.post(
        "/admin/config",
        json={"field": "upstream_host", "value": "app-prod.internal"},
        headers={"X-OAG-Role": "admin", "X-OAG-User": "admin1", "X-OAG-Version": "2026.10.2"},
    )
    assert res.status_code == 200


def test_patch_audit_identifies_vulnerable_appliances():
    inventory = [
        {"hostname": "oag-1", "version": "2026.9.1"},
        {"hostname": "oag-2", "version": "2026.10.2"},
    ]
    report = audit_inventory(inventory)
    assert report["vulnerable_appliances"] == 1