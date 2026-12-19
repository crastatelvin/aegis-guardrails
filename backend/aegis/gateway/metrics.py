"""Prometheus metrics for the gateway."""

from __future__ import annotations

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

REQUEST_COUNT = Counter("aegis_requests_total", "Guardrail requests", ["rail", "action"])
REQUEST_LATENCY = Histogram(
    "aegis_request_duration_seconds",
    "Guardrail pipeline latency",
    ["rail"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)
PROVIDER_REQUESTS = Counter("aegis_provider_requests_total", "Proxied LLM requests", ["provider", "status"])
DEGRADED = Counter("aegis_degraded_total", "Degraded detector events", ["reason"])
BLOCKED = Counter("aegis_blocked_total", "Blocked requests by category", ["category"])


def record_decision(rail: str, action: str, latency_ms: float, categories: list[str] | None = None) -> None:
    REQUEST_COUNT.labels(rail=rail, action=action).inc()
    REQUEST_LATENCY.labels(rail=rail).observe(max(latency_ms, 0.0) / 1000.0)
    if action == "block":
        for category in categories or ["unknown"]:
            BLOCKED.labels(category=category).inc()


def metrics_payload() -> tuple[bytes, str]:
    return generate_latest(), CONTENT_TYPE_LATEST
