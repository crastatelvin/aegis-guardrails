# Limitations and Honest Claims

- **Guardrails are probabilistic.** Pattern, heuristic, and classifier detectors
  can be evaded and can produce false positives. Do not treat AEGIS as the only
  security boundary for high-impact actions: combine it with least privilege,
  tool allowlists, egress controls, sandboxing, and human approval.
- **Streaming cannot retract flushed tokens.** In incremental mode, tokens
  already released past the holdback window cannot be recalled. Use buffered
  mode when output must be fully validated before any content is delivered.
  Tool calls and JSON schema enforcement automatically force buffered mode.
- **Built-in detectors are deterministic first-party layers.** They cover
  injection/jailbreak patterns and encodings, PII patterns with validators,
  secrets/entropy, toxicity patterns, prompt-leak canaries/similarity, URL
  egress, JSON schema, grounding heuristics, dangerous code, and topic policies.
  Optional neural detectors (Llama Prompt Guard 2, Llama Guard 3/4, Presidio
  NER) are included behind the `neural` extra and disabled by default; models
  are not bundled and depend on transformers/torch/Presidio availability.
- **PII coverage** includes emails, phone numbers, SSN, Luhn-valid cards, IPs,
  Aadhaar, PAN, IBAN, and credential assignments; NER types (names, addresses)
  require enabling the optional `pii_ner` detector with Presidio installed.
- **Grounding** is a heuristic claim-overlap/citation check, not a formal
  entailment model. Treat it as a signal to flag/escalate, not proof.
- **Multi-turn session rail** accumulates risk scores and terminates sessions
  over threshold; it is not a trained conversational jailbreak classifier.
- **MCP proxy** supports HTTP streamable JSON-RPC MCP servers, manifest
  pinning/drift detection, description/output scanning, allowlists, and
  approvals. It does not spawn local stdio MCP processes or sandbox tool
  execution—use isolated tool runtimes for that.
- **Tool sandboxing** is external to AEGIS: the gateway guards arguments and
  outputs and can require approval, but the runtime executing tools must still
  enforce least privilege and network egress controls.
- **Rate limiter and breaker state** are in-memory unless Redis is configured
  for rate limits; breaker state is per worker process.
- **Payload store and archives**: encrypted payloads require both server and
  tenant opt-in and are purged after expiry; archives are signed, read-only
  JSONL+manifest files on local/volume storage or S3 Object Lock (boto3
  required). Archive listing/verification works per tenant directory.
- **Multi-region** is deployment guidance: run regional gateways and keep
  data residency per region; automated cross-region replication is not bundled.
- **OIDC/SCIM** support single-tenant console provisioning; multi-tenant SCIM
  mapping and IdP group-to-role mapping are minimal.
- **Decision cache** stores only deterministic non-blocking decisions for
  input/output rails up to 16k chars, scoped by tenant/policy/detector versions.
  Every request is still audited; cache hits skip detector execution only.
  Blocking decisions and breaker-downgraded outcomes are never cached so the
  circuit breaker observes every block.
- **License:** Apache-2.0. Optional neural models (Llama Guard / Prompt Guard)
  and hosted providers are governed by their own licenses and terms.
