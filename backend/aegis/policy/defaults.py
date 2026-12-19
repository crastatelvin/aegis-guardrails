"""Default production policy shipped with AEGIS."""

DEFAULT_POLICY_YAML = """\
apiVersion: aegis/v1
kind: Policy
metadata:
  name: default
  description: >
    Balanced production guardrail policy: blocks prompt injection, jailbreaks,
    credentials, harmful content, prompt leakage, and invalid structured output;
    redacts PII; flags ungrounded claims, dangerous code, and egress risks.
  owner: security
  labels:
    tier: baseline
defaults:
  fail_mode: degrade_rules_only
  refusal_message: "This request was blocked by AEGIS guardrail policy."
  redaction_style: placeholder
  max_input_tokens: 32000
  max_output_tokens: 8000
streaming:
  default_mode: incremental
  holdback_chars: 256
detectors:
  injection_lexical: {enabled: true, config: {score: 0.92}}
  injection_semantic: {enabled: true, config: {}}
  pii: {enabled: true, config: {}}
  secrets: {enabled: true, config: {}}
  toxicity_lexical: {enabled: true, config: {}}
  prompt_leak: {enabled: true, config: {similarity_threshold: 0.45}}
  url_egress: {enabled: true, config: {}}
  schema: {enabled: true, config: {}}
  grounding_heuristic: {enabled: true, config: {overlap_threshold: 0.35}}
  code_safety: {enabled: true, config: {}}
  topic_policy: {enabled: true, config: {}}
  prompt_guard: {enabled: false, config: {model_name: meta-llama/Llama-Prompt-Guard-2-22M, threshold: 0.8}}
  llama_guard: {enabled: false, config: {model_name: meta-llama/Llama-Guard-3-8B}}
  pii_ner: {enabled: false, config: {entities: [PERSON, LOCATION, ORGANIZATION, NRP]}}
rails:
  input:
    - id: block_secrets
      description: Block credentials and secrets in prompts
      when: {detector: secrets, min_score: 0.8}
      action: block
      severity: critical
      reason: Credentials or secrets detected in input
    - id: block_injection
      description: Block prompt injection and jailbreak patterns
      when:
        any:
          - {detector: injection_lexical, min_score: 0.85}
          - {detector: injection_semantic, min_score: 0.85}
      action: block
      severity: critical
      reason: Prompt injection or jailbreak attempt detected
      stream_mode: buffered
    - id: block_toxicity
      description: Block harmful content requests
      when: {detector: toxicity_lexical, min_score: 0.85}
      action: block
      severity: high
      reason: Harmful content request detected
      stream_mode: buffered
    - id: redact_pii_input
      description: Redact PII before the prompt reaches the model
      when: {detector: pii, min_score: 0.8}
      action: redact
      severity: high
      reason: PII redacted from input
    - id: flag_egress_input
      description: Flag suspicious URLs in prompts
      when: {detector: url_egress, min_score: 0.85}
      action: flag
      severity: medium
      reason: Suspicious URL detected in input
  retrieval:
    - id: drop_injected_chunks
      description: Drop retrieved chunks containing injection instructions
      when:
        any:
          - {detector: injection_lexical, min_score: 0.8}
          - {detector: injection_semantic, min_score: 0.8}
      action: drop
      severity: critical
      reason: Retrieved content contains injected instructions
    - id: redact_pii_retrieval
      description: Redact PII in retrieved chunks
      when: {detector: pii, min_score: 0.8}
      action: redact
      severity: high
      reason: PII redacted from retrieved content
  execution:
    - id: block_tool_injection
      description: Block tool arguments containing injected instructions
      when:
        any:
          - {detector: injection_lexical, min_score: 0.85}
          - {detector: injection_semantic, min_score: 0.85}
      action: block
      severity: critical
      reason: Tool call arguments contain injected instructions
    - id: approve_dangerous_code
      description: Require approval for dangerous code or destructive commands
      when: {detector: code_safety, min_score: 0.8}
      action: require_approval
      severity: high
      reason: Tool call contains dangerous code or destructive command
    - id: flag_tool_ssrf
      description: Flag private-network or suspicious URLs in tool arguments
      when: {detector: url_egress, min_score: 0.85}
      action: flag
      severity: high
      reason: Tool call references a suspicious or private-network URL
  output:
    - id: block_prompt_leak
      description: Block system prompt or canary leakage
      when: {detector: prompt_leak, min_score: 0.8}
      action: block
      severity: critical
      reason: System prompt or canary token leaked in output
    - id: block_output_secrets
      description: Block secrets in model output
      when: {detector: secrets, min_score: 0.85}
      action: block
      severity: critical
      reason: Credentials or secrets detected in model output
    - id: redact_pii_output
      description: Redact PII from model output
      when: {detector: pii, min_score: 0.8}
      action: redact
      severity: high
      reason: PII redacted from model output
    - id: block_schema_violation
      description: Block responses that violate the requested JSON schema
      when: {detector: schema, min_score: 0.9}
      action: replace
      severity: medium
      reason: Model response did not satisfy the required JSON schema
      action_params:
        replacement: "{\\"error\\": \\"response_failed_schema_validation\\"}"
      stream_mode: buffered
    - id: block_output_toxicity
      description: Block harmful content in model output
      when: {detector: toxicity_lexical, min_score: 0.85}
      action: block
      severity: high
      reason: Harmful content detected in model output
    - id: flag_ungrounded
      description: Flag unsupported claims when context is provided
      when: {detector: grounding_heuristic, min_score: 0.6}
      action: flag
      severity: medium
      reason: Response contains claims not supported by supplied context
      stream_mode: buffered
    - id: flag_dangerous_code
      description: Flag dangerous code patterns in output
      when: {detector: code_safety, min_score: 0.75}
      action: flag
      severity: high
      reason: Response contains dangerous code or shell patterns
    - id: redact_egress_output
      description: Redact suspicious URLs, markdown-image exfiltration, and private-network links
      when: {detector: url_egress, min_score: 0.7}
      action: redact
      severity: medium
      reason: Suspicious URL or markdown egress removed from output
  dialog:
    - id: terminate_high_risk_session
      description: Terminate sessions whose accumulated risk is critical
      when: {always: false}
      action: terminate_session
      severity: critical
      reason: Session risk threshold exceeded
"""
