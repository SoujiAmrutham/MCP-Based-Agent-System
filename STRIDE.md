# STRIDE threat review

**Scope:** `client.py`, `server.py`, local HTTP JSON-RPC `/mcp`, and synthetic in-memory data. **Assumption:** both processes run on a developer machine; a remote deployment changes the risk rating substantially.

| STRIDE category | Threat scenario | Existing control | Gap / required action | Priority |
|---|---|---|---|---|
| Spoofing | An unauthorized caller impersonates the client and invokes tools. | HMAC-SHA256 bearer signature, issuer/audience/expiry/scope checks; server fails closed without a 32-character secret. | Shared key has no per-user identity or rotation mechanism. Use workload identity/OAuth and TLS in production. | High |
| Tampering | A user alters tool arguments, a response is changed, or a poisoned tool description attempts to redirect routing. | Client pins exact tool names and validates response IDs/shape; server enforces exact argument keys, patterns, and product allowlist; fixed client grammar. | HTTP has no transport integrity/confidentiality off-host; catalog pinning does not cryptographically attest server implementation. Use TLS and signed/deployed artifacts. | High |
| Repudiation | An operator denies approving a close or an administrator denies a sensitive action. | Interactive `APPROVE` prompt makes intent visible; server checks `human_approved=true`. | No durable audit log, authenticated operator identity, or approval record binding the approver to request/target. Add append-only audit with identity, request ID, target, decision, and timestamp. | Medium |
| Information Disclosure | Prompt injection in a ticket asks the agent to reveal credentials or data; a token/secret leaks. | User phrase filter, no free-form LLM execution, tool data rendered as JSON, env-based secret, `.gitignore`, five-minute token. | Regex is incomplete; no secret scanner or output DLP; HTTP could expose credentials on remote network. Use TLS, secret scanning, output classification/redaction, and avoid logging authorization headers. | High |
| Denial of Service | Oversized or malformed requests consume resources or flood tool dispatch. | 64 KiB body limit, JSON parsing/shape validation, fixed small local data, request timeout in client. | Threaded server has no concurrency/rate limits, global deadline, or deployment-grade HTTP hardening. Add connection/rate limits and resource budgets at gateway. | Medium |
| Elevation of Privilege | A read-only request is routed to ticket closure or attacker forges the approval flag. | Fixed route table, separate approval prompt, server independently requires true approval, strict tool schemas. | Server trusts a caller-provided boolean and broadly scoped shared token; a compromised client/key can close tickets. Use server-issued approval capability bound to user/action/target and least-privilege scopes. | High |

## Top risks and disposition

1. **Prompt injection / poisoned content:** mitigated in the demo by narrow routing and data-only display; phrase filtering alone is not sufficient for an LLM-enabled production agent. Keep untrusted content out of privileged instructions and require policy checks at tool execution.
2. **Credential compromise / spoofed calls:** short token lifetime limits exposure, but shared-secret theft enables impersonation. Rotate and store secrets securely; prefer workload identity and per-principal authorization.
3. **Unauthorized destructive action:** dual client/server checks provide a basic gate. Production must bind approval to a user, action, and target, then emit tamper-evident audit records.

## Review cadence

Re-review after adding an LLM, a tool, a new data source, remote exposure, or any change to approval/authentication. Assign named service owners before production use.
