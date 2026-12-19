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
  They do not include neural guard models (Llama Guard / Prompt Guard / NER)
  out of the box; those can be added as detector plugins or through a provider.
- **PII coverage** includes emails, phone numbers, SSN, Luhn-valid cards, IPs,
  Aadhaar, PAN, IBAN, and credential assignments. Names, addresses, and many
  national IDs require NER/Presidio recognizers to be added.
- **Grounding** is a heuristic claim-overlap/citation check, not a formal
  entailment model. Treat it as a signal to flag/escalate, not proof.
- **Multi-turn session rail** accumulates risk scores and terminates sessions
  over threshold; it is not a trained conversational jailbreak classifier.
- **Tool-call rail** supports allowlists, argument scanning, untrusted
  provenance approval and continues-approval records; it does not execute
  tools, so actual sandboxing must live in your tool runtime.
- **Rate limiting** is in-memory unless Redis is configured; multi-worker
  production deployments should enable Redis.
- **Audit payload storage** (encrypted raw text) schema exists but is not
  enabled by default and has no retrieval UI.
- **MCP proxy** endpoint is not implemented in this milestone; tool-call rails
  and provider proxying are implemented.
- **License:** the repository LICENSE file is CC BY-NC 4.0 (non-commercial).
  Commercial production use requires changing the license with the owner.
