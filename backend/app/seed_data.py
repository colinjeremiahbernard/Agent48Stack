from __future__ import annotations

import json
import random
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .models import AlertPreset

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
SEED_DB_PATH = DATA_DIR / "ops_demo.db"
SEED_LOGS_PATH = DATA_DIR / "service_logs.jsonl"
SEED_DEPLOYS_PATH = DATA_DIR / "deploys.json"


ALERT_PRESETS: list[AlertPreset] = [
    AlertPreset(
        id="checkout_spike_eu",
        title="EU Apple Pay Checkout Failure Spike",
        severity="critical",
        service="payments-api",
        prompt=(
            "Investigate why overall checkout failures spiked sharply over the last 4 hours. "
            "Identify the exact region, payment method, root cause error, and any correlated deployment."
        ),
        summary="Checkout failure rate jumped from ~1.8% baseline in the last 4h.",
    ),
    AlertPreset(
        id="webhook_backlog_apac",
        title="APAC Enterprise Webhook Delivery Drop",
        severity="high",
        service="webhook-dispatcher",
        prompt=(
            "Orders in APAC are stuck in pending_fulfillment over the last 2 hours. "
            "Investigate webhook delivery failures, affected customer tier, and downstream impact."
        ),
        summary="Enterprise order fulfillment stalled in APAC with rising webhook failures.",
    ),
    AlertPreset(
        id="latency_promo_regression",
        title="Checkout P95 Latency Spike on Promo Orders",
        severity="high",
        service="pricing-worker",
        prompt=(
            "Checkout latency spiked from ~210ms to over 1,500ms in the past 6 hours. "
            "Pinpoint which segment or feature triggers the slowness and find the culprit service."
        ),
        summary="Checkout response latency degraded ~8x for a subset of transactions.",
    ),
]


def ensure_seed_data(force: bool = False) -> None:
    """Create deterministic Payments & Orders Ops SQLite DB, JSONL logs, and deploy history."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if (
        not force
        and SEED_DB_PATH.exists()
        and SEED_LOGS_PATH.exists()
        and SEED_DEPLOYS_PATH.exists()
    ):
        return

    rng = random.Random(48048)
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)

    if SEED_DB_PATH.exists():
        SEED_DB_PATH.unlink()

    conn = sqlite3.connect(SEED_DB_PATH)
    cur = conn.cursor()

    cur.executescript(
        """
        CREATE TABLE orders (
            order_id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            region TEXT NOT NULL,
            tier TEXT NOT NULL,
            payment_method TEXT NOT NULL,
            promo_code TEXT,
            amount_usd REAL NOT NULL,
            status TEXT NOT NULL,
            checkout_latency_ms INTEGER NOT NULL,
            failure_reason TEXT
        );

        CREATE TABLE webhook_events (
            event_id TEXT PRIMARY KEY,
            order_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            region TEXT NOT NULL,
            tier TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            http_status INTEGER NOT NULL,
            retry_count INTEGER NOT NULL,
            error_message TEXT
        );

        CREATE INDEX idx_orders_created_at ON orders(created_at);
        CREATE INDEX idx_orders_region_method ON orders(region, payment_method);
        CREATE INDEX idx_webhooks_created_at ON webhook_events(created_at);
        """
    )

    regions = ["US", "EU", "APAC"]
    region_weights = [0.45, 0.35, 0.20]
    tiers = ["standard", "pro", "enterprise"]
    tier_weights = [0.60, 0.25, 0.15]
    methods = ["card", "apple_pay", "bank_transfer"]
    method_weights = [0.55, 0.30, 0.15]
    promos = [None, None, None, None, "STACK48", "WINTER20", "VIP15"]

    orders_rows: list[tuple] = []
    webhook_rows: list[tuple] = []
    log_entries: list[dict] = []

    order_seq = 10000
    event_seq = 50000

    # Generate 72 hours of hourly traffic: baseline first 66h, staggered anomalies in last 6h
    for hours_ago in range(71, -1, -1):
        slot_time = now - timedelta(hours=hours_ago)
        # ~35 orders per hour -> ~2,520 orders total (fast to query, rich signal)
        n_orders = rng.randint(32, 40)
        for _ in range(n_orders):
            order_seq += 1
            created_at = slot_time + timedelta(
                minutes=rng.randint(0, 59), seconds=rng.randint(0, 59)
            )
            ts_iso = created_at.isoformat()
            region = rng.choices(regions, weights=region_weights, k=1)[0]
            tier = rng.choices(tiers, weights=tier_weights, k=1)[0]
            method = rng.choices(methods, weights=method_weights, k=1)[0]
            promo = rng.choice(promos)
            amount = round(rng.uniform(29.0, 480.0) * (2.4 if tier == "enterprise" else 1.0), 2)

            status = "fulfilled"
            failure_reason = None
            latency_ms = rng.randint(145, 290)

            # Baseline noise (~1.8% failure)
            if rng.random() < 0.018:
                status = "failed"
                failure_reason = rng.choice(["CARD_DECLINED", "INSUFFICIENT_FUNDS"])

            # Scenario A: T-4h EU + apple_pay checkout failures spike (~82% fail rate in slice)
            if hours_ago < 4 and region == "EU" and method == "apple_pay":
                if rng.random() < 0.84:
                    status = "failed"
                    failure_reason = "ERR_EU_GATEWAY_TOKEN_EXPIRED"
                    latency_ms = rng.randint(310, 460)
                    log_entries.append(
                        {
                            "timestamp": ts_iso,
                            "service": "payments-api",
                            "level": "ERROR",
                            "region": "EU",
                            "payment_method": "apple_pay",
                            "error_code": "ERR_EU_GATEWAY_TOKEN_EXPIRED",
                            "message": "Apple Pay merchant session token rejected by eu-west-gateway (HTTP 401)",
                            "order_id": f"ORD-{order_seq}",
                        }
                    )

            # Scenario C: T-6h promo_code latency spike (pricing-worker v1.9.2 unindexed lookup)
            if hours_ago < 6 and promo is not None and status != "failed":
                latency_ms = rng.randint(1450, 2350)
                if rng.random() < 0.45:
                    log_entries.append(
                        {
                            "timestamp": ts_iso,
                            "service": "pricing-worker",
                            "level": "WARN",
                            "region": region,
                            "error_code": "SLOW_QUERY_DISCOUNT_AUDIT",
                            "duration_ms": latency_ms,
                            "message": f"Full table scan on promo_redemptions for code={promo} took {latency_ms}ms",
                            "order_id": f"ORD-{order_seq}",
                        }
                    )

            # Scenario B: T-2h APAC + enterprise webhook drops -> orders stuck in pending_fulfillment
            webhook_status = 200
            webhook_retries = 0
            webhook_err = None
            if status == "fulfilled":
                if hours_ago < 2 and region == "APAC" and tier == "enterprise":
                    if rng.random() < 0.88:
                        status = "pending_fulfillment"
                        webhook_status = 429
                        webhook_retries = 5
                        webhook_err = "WEBHOOK_RATE_LIMIT_APAC_DISPATCHER"
                        log_entries.append(
                            {
                                "timestamp": ts_iso,
                                "service": "webhook-dispatcher",
                                "level": "ERROR",
                                "region": "APAC",
                                "tier": "enterprise",
                                "error_code": "WEBHOOK_RATE_LIMIT_APAC_DISPATCHER",
                                "message": "Enterprise ERP webhook target returned HTTP 429; max retries (5) exhausted",
                                "order_id": f"ORD-{order_seq}",
                            }
                        )
                elif rng.random() < 0.012:
                    webhook_status = 502
                    webhook_retries = 1
                    webhook_err = "TRANSIENT_UPSTREAM_TIMEOUT"

                event_seq += 1
                webhook_rows.append(
                    (
                        f"WH-{event_seq}",
                        f"ORD-{order_seq}",
                        ts_iso,
                        region,
                        tier,
                        f"https://erp.{region.lower()}.partner.internal/webhooks/orders",
                        webhook_status,
                        webhook_retries,
                        webhook_err,
                    )
                )

            orders_rows.append(
                (
                    f"ORD-{order_seq}",
                    ts_iso,
                    region,
                    tier,
                    method,
                    promo,
                    amount,
                    status,
                    latency_ms,
                    failure_reason,
                )
            )

        # Add normal background INFO/WARN logs per hour
        log_entries.append(
            {
                "timestamp": (slot_time + timedelta(minutes=15)).isoformat(),
                "service": "payments-api",
                "level": "INFO",
                "region": "GLOBAL",
                "error_code": "HEARTBEAT_OK",
                "message": "Gateway health check passed across US, EU, APAC",
            }
        )

    cur.executemany(
        """
        INSERT INTO orders (
            order_id, created_at, region, tier, payment_method, promo_code,
            amount_usd, status, checkout_latency_ms, failure_reason
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        orders_rows,
    )
    cur.executemany(
        """
        INSERT INTO webhook_events (
            event_id, order_id, created_at, region, tier, endpoint,
            http_status, retry_count, error_message
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        webhook_rows,
    )
    conn.commit()
    conn.close()

    log_entries.sort(key=lambda item: item["timestamp"])
    with SEED_LOGS_PATH.open("w", encoding="utf-8") as f:
        for entry in log_entries:
            f.write(json.dumps(entry) + "\n")

    deploys = [
        {
            "deploy_id": "DEP-4810",
            "service": "pricing-worker",
            "version": "v1.9.2",
            "deployed_at": (now - timedelta(hours=6, minutes=10)).isoformat(),
            "author": "ci-bot",
            "change_summary": "Enable live promo_redemptions audit join on every checkout calculation",
            "risk_tags": ["database", "promo_code", "latency"],
        },
        {
            "deploy_id": "DEP-4811",
            "service": "payments-api",
            "version": "v2.14.8",
            "deployed_at": (now - timedelta(hours=4, minutes=12)).isoformat(),
            "author": "release-automation",
            "change_summary": "Rotate EU Apple Pay merchant session secret & strict token TTL validation",
            "risk_tags": ["EU", "apple_pay", "auth_token"],
        },
        {
            "deploy_id": "DEP-4812",
            "service": "webhook-dispatcher",
            "version": "v3.4.1",
            "deployed_at": (now - timedelta(hours=2, minutes=8)).isoformat(),
            "author": "platform-ops",
            "change_summary": "Lower APAC enterprise concurrency cap from 50 to 4 req/s per tenant",
            "risk_tags": ["APAC", "enterprise", "webhooks", "rate_limit"],
        },
    ]
    SEED_DEPLOYS_PATH.write_text(json.dumps(deploys, indent=2), encoding="utf-8")
