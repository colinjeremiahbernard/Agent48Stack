from __future__ import annotations

from fastapi.testclient import TestClient

from app.connectors import SQLiteConnector
from app.main import app
from app.seed_data import SEED_DB_PATH

client = TestClient(app)


def test_health_and_sources():
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"

    src = client.get("/api/sources")
    assert src.status_code == 200
    data = src.json()
    assert data["source_id"] == "seeded_ops"
    table_names = {t["name"] for t in data["tables"]}
    assert {"orders", "webhook_events"}.issubset(table_names)
    assert data["log_entries_count"] > 0
    assert data["deploy_events_count"] == 3


def test_readonly_connector_blocks_mutations():
    conn = SQLiteConnector(SEED_DB_PATH, "seeded_ops", "Demo", "seeded_ops")
    for bad_sql in [
        "DELETE FROM orders",
        "DROP TABLE orders",
        "SELECT * FROM orders; DROP TABLE orders",
        "UPDATE orders SET status='ok'",
    ]:
        try:
            conn.execute_readonly(bad_sql)
            raise AssertionError(f"Expected ValueError for: {bad_sql}")
        except ValueError:
            pass


def test_investigate_checkout_scenario():
    resp = client.post(
        "/api/investigate",
        json={
            "prompt": "Why did EU Apple Pay checkout failures spike in the last 4 hours?",
            "alert_title": "EU Apple Pay Checkout Spike",
        },
    )
    assert resp.status_code == 200
    bundle = resp.json()
    assert bundle["bundle_id"].startswith("PRF-")
    assert len(bundle["verification_hash"]) == 64
    assert "ERR_EU_GATEWAY_TOKEN_EXPIRED" in bundle["root_cause"]
    assert any(h["status"] == "confirmed" for h in bundle["hypotheses"])
    assert len(bundle["evidence"]) >= 2
    assert len(bundle["correlated_deploys"]) >= 1
    assert "Agent48Stack Proof Bundle" in bundle["markdown_report"]


def test_investigate_webhook_and_latency_scenarios():
    wh = client.post(
        "/api/investigate",
        json={"prompt": "APAC orders are stuck in pending_fulfillment due to webhook errors."},
    )
    assert wh.status_code == 200
    assert "DEP-4812" in wh.json()["root_cause"]

    lat = client.post(
        "/api/investigate",
        json={"prompt": "Checkout latency spiked to 1800ms on promo_code orders."},
    )
    assert lat.status_code == 200
    assert "DEP-4810" in lat.json()["root_cause"]


def test_upload_csv_and_investigate_then_reset():
    csv_payload = (
        "service,region,status,latency_ms\n"
        "auth,us,ok,120\n"
        "auth,us,ok,135\n"
        "billing,eu,error,2450\n"
        "billing,eu,error,2600\n"
    ).encode("utf-8")
    up = client.post(
        "/api/upload",
        files={"file": ("incidents.csv", csv_payload, "text/csv")},
    )
    assert up.status_code == 200
    up_data = up.json()
    assert up_data["source_type"] == "uploaded_csv"
    assert up_data["tables"][0]["row_count"] == 4

    inv = client.post(
        "/api/investigate",
        json={"prompt": "Find anomalies in latency_ms and status"},
    )
    assert inv.status_code == 200
    assert inv.json()["source_id"] == up_data["source_id"]
    assert len(inv.json()["evidence"]) >= 1

    reset = client.post("/api/reset-demo")
    assert reset.status_code == 200
    assert reset.json()["source_id"] == "seeded_ops"


def test_remediate_dispatch():
    res = client.post(
        "/api/remediate",
        json={
            "bundle_id": "PRF-TEST0001",
            "action_type": "rollback_config",
            "target": "payments-api",
            "title": "Rollback DEP-4811",
            "payload": {"target_version": "v2.14.7"},
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "dispatched"
    assert data["receipt_id"].startswith("REM-")


def test_investigate_stream_sse():
    with client.stream(
        "POST",
        "/api/investigate/stream",
        json={"prompt": "Why did EU Apple Pay checkout failures spike?"},
    ) as resp:
        assert resp.status_code == 200
        body = "".join(resp.iter_text())
    assert '"type": "stage"' in body
    assert '"stage": "PROVE"' in body
    assert '"type": "complete"' in body

