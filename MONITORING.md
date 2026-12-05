# Monitoring signals and alerts

The current demo prints basic HTTP access lines and does not persist security events. These signals are implementation requirements for a deployed instance; never log bearer tokens, shared secrets, or raw sensitive payloads.

| Priority risk | Signal to collect | Alert condition | Response |
|---|---|---|---|
| Prompt injection or tool poisoning | Count of input guardrail blocks; catalog fingerprint changes; unknown tool/schema rejection; malformed tool result; suspicious instruction-like text in retrieved content (store only classification/hash or redacted excerpt). | Any catalog change outside an approved deployment; any attempted unknown tool; or >5 injection/validation blocks for one principal in 10 minutes. | Disable affected tool/session, preserve redacted evidence, inspect source content and deployment against `INCIDENT_RESPONSE.md`. |
| Credential compromise / spoofing | Authentication failures grouped by source/principal; expired/invalid token rate; token issuer/audience/scope failures; secret rotation events. | >10 authentication failures from one source in 5 minutes, or any valid token used from an unexpected host/identity. | Rate-limit or block source, rotate/revoke credentials, inspect access history, and confirm expected client identity. |
| Unauthorized destructive action | Sensitive tool requests, approval decisions, approver identity, target, request ID, result, and denial reason in append-only audit log. | Any write without a valid bound approval; any approval mismatch; or unusual write volume (e.g., >3 closes per principal in 10 minutes). | Disable write tool, alert service owner, verify target changes, restore if needed, and investigate approval path. |

## Baseline operational signals

Also track request volume and latency by method/tool, 4xx/5xx rates, body-size rejections, server restarts, and concurrency saturation. Use a synchronized clock and retain audit events under the organization’s approved retention policy. Alert thresholds above are starter values; tune them to normal traffic and document an owner and on-call route before production.
