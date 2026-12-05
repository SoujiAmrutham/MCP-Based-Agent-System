# Threat model

## Scope and trust boundaries

- **User to client:** user text is untrusted. The client accepts a small fixed command grammar and blocks common prompt-injection and secret-exfiltration phrases before routing.
- **Client to MCP server:** network boundary. Every HTTP request must carry a short-lived HMAC-signed bearer token. The shared secret exists only in the two process environments.
- **MCP server to tools/data:** tool boundary. The server treats arguments as untrusted, enforces exact keys, types/patterns, and product allowlists, and returns bounded local JSON data.
- **Tool output to user/client:** tool output is untrusted, including ticket summaries. The client renders it as escaped JSON text and never routes it back as instructions.
- **Sensitive action boundary:** ticket closure requires a human confirmation in the client and an explicit approval boolean checked again by the server.

## Data flow

1. The client signs a token containing issuer, audience, issue time, five-minute expiry, scopes, and a random token ID.
2. It sends a JSON-RPC request to `/mcp` with `Authorization: Bearer <token>`.
3. The server verifies token signature and claims before parsing and dispatching MCP methods.
4. The server validates tool name and exact arguments, reads or updates demo data, then returns JSON-RPC results.
5. The client checks response ID, MCP content shape, and tool catalog, and displays results as untrusted data.

## Risks and mitigations

| Risk | Mitigation | Residual risk |
|---|---|---|
| Prompt injection in user input or retrieved ticket text could redirect the agent or expose data. | Fixed command grammar and injection phrase filter; no general LLM execution; retrieved text is emitted as quoted JSON and never interpreted. | Phrase filters are incomplete. A production agent needs a model-independent policy layer and careful handling of retrieved content. |
| Tool poisoning or a compromised server could advertise a malicious tool or malformed output. | Client pins the expected tool names, checks catalog completeness, validates JSON-RPC IDs and content shape, and permits only fixed routes. | A malicious server with the shared secret or changed behavior behind an approved tool is not fully contained. |
| Unauthorized caller could invoke tools or forge approval. | HMAC-SHA256 signature verification; 5-minute expiry, issuer, audience, and scope checks; server independently requires explicit `human_approved=true` for closure. | Shared-secret theft permits token minting; there is no per-user identity, replay cache, or fine-grained authorization. |
| Malformed or oversized input could cause parser/resource abuse. | Request body cap (64 KiB), JSON-RPC shape checks, exact argument checks, and bounded local datasets. | The standard-library demo server is not hardened for hostile internet traffic or denial-of-service. |
| Sensitive data could leak in transit or credentials could be committed. | Demo binds to localhost by default; secret comes from environment; `.gitignore` excludes `.env`; no live/customer data is included. | HTTP has no encryption. Remote deployment must use TLS, secure secret distribution/rotation, and audit logging. |

## Assumptions and limitations

The server and client processes are trusted and run on one machine for demonstration. Inventory and tickets are fake in-memory records. The HMAC shared secret authenticates possession of the secret, not a human identity. The client approval prompt is suitable only for an interactive terminal; unattended deployments need a separate approval service and auditable identity. This repo demonstrates controls and does not claim production readiness.
