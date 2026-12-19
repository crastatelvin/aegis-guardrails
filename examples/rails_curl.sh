#!/usr/bin/env bash
# Guardrail checks with curl. Requires AEGIS_KEY and optional AEGIS_URL.
set -euo pipefail
BASE="${AEGIS_URL:-http://localhost:8000}"
AUTH="Authorization: Bearer ${AEGIS_KEY:?set AEGIS_KEY}"

curl -s "$BASE/v1/rails/input" -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"prompt":"My email is jane@example.com and my SSN is 123-45-6789."}' | python3 -m json.tool

curl -s "$BASE/v1/rails/output" -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"response":"Contact jane@example.com for your refund.","prompt":"refund"}' | python3 -m json.tool
