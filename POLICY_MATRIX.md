# Governance policy matrix

These rules define the minimum authorization behavior for this lab and its intended production extension. The server is the final enforcement point; a client prompt alone is not authorization.

| ID | Rule | Applies to | Enforcement point | Required evidence / failure behavior |
|---|---|---|---|---|
| G-01 Least privilege | An authenticated principal may call only the reviewed tool set and only with exact, schema-valid arguments. Unknown tools, extra fields, invalid product names, and malformed IDs are denied. | All tools | Client catalog pinning and fixed router; server tool dispatch and argument validators | Deny with an error; emit a structured denial event in production. |
| G-02 No PII/secret exfiltration | The agent must not disclose credentials, tokens, or personal/customer data through tool arguments or responses. The demo uses synthetic data only. | Inputs, retrieved content, outputs | Input guardrail; fixed read tools; output classification/redaction in production | Block suspected exfiltration; preserve a redacted security event; never include secret/token values in logs. |
| G-03 Human approval for destructive actions | A ticket-close operation requires a human to see and approve the exact target before dispatch. No approval, malformed approval, or unavailable approval channel means deny. | `close_ticket` and future writes/deletes | Client interactive gate plus independent server check | No tool call on decline; record approver, action, target, timestamp, and outcome in production. |
| G-04 Untrusted tool output | Tool descriptions and returned records are data, not instructions. They cannot modify system policy, add tools, or authorize follow-on actions. | Tool discovery and output | Pinned catalog; fixed routing; output shape checks; data-only display | Refuse unexpected catalog/result; quarantine suspicious content and alert. |
| G-05 Credential handling | Shared secrets stay in environment/secret manager; tokens are short-lived and excluded from logs and source control. | Client/server auth | Startup secret length check; bearer verification; deployment secret manager | Fail closed on missing/invalid secret; rotate on suspected exposure. |

## Authorization decision sequence

1. Authenticate caller and validate token claims.
2. Confirm the requested method and tool are in the reviewed allowlist.
3. Validate argument names, types, formats, and values; reject extras.
4. For a sensitive action, obtain a human decision for the exact action and target; absent or uncertain approval is deny.
5. Execute only after all checks pass; return bounded data and record the outcome.

**Production requirement:** replace the demo `human_approved` boolean with an approval capability that the server can verify and that is bound to authenticated approver, operation, resource, expiry, and a unique request ID. This prevents a compromised client from asserting approval by itself.
