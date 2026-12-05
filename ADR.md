# ADR: Security boundaries for the MCP agent lab

**Status:** Accepted for this lab · **Date:** 2026-12-05

## Decision

Keep the agent deliberately narrow: a fixed-grammar interactive client calls a pinned set of MCP tools through authenticated JSON-RPC. The server verifies short-lived HMAC bearer tokens and validates every tool argument. Read-only lookups are available to an authenticated client; ticket closure is gated by an interactive human confirmation and a server-side approval field. Tool output is data and is never interpreted as instructions.

## Context and architecture

```text
Human operator
   | typed command / explicit approval
   v
Client [input filter, fixed router, reviewed tool catalog]
   | HTTPS in production; lab uses localhost HTTP
   | JSON-RPC + short-lived signed bearer token
   v
MCP server [token verification, schema/allowlist validation]
   | fixed tool dispatch
   v
Demo inventory and ticket records
```

The demo uses in-memory records and no model API. Production deployment must put TLS, managed secret distribution/rotation, authenticated user identity, durable audit storage, and an independent approval workflow in place before exposing tools remotely.

## Principals

| Principal | Authority | Security expectation |
|---|---|---|
| Human operator | Request read operations; approve a ticket close | Approval is deliberate, visible, and tied to the displayed target. |
| MCP client process | Route the three reviewed commands; sign requests | Runs in a controlled environment; never treats retrieved text as policy. |
| MCP server process | Authenticate client; dispatch tools; change demo ticket status | Fails closed on invalid credentials, method, schema, or approval. |
| Tool/data source | Return inventory or ticket data | Treat all content as untrusted, including instructions embedded in records. |
| Network/host administrator | Control local runtime and transport | In production, protects secrets, endpoint, logs, and host integrity. |

## Trust boundaries and data classes

1. **User → client:** untrusted command text and approval response.
2. **Client → server:** authenticated but externally transported JSON-RPC request. The demo uses HTTP on loopback; remote traffic must use TLS.
3. **Server → tool/data:** untrusted arguments cross into a privileged dispatch boundary; exact keys, patterns, and allowlists constrain them.
4. **Tool output → client/user:** untrusted retrieved content; it may contain prompt injection and is displayed only as data.

| Class | Examples | Handling |
|---|---|---|
| Public | Tool names, protocol documentation | May be published. |
| Internal demo data | Fake ticket summaries and stock quantities | Keep synthetic; do not substitute customer records in this lab. |
| Secret | HMAC shared secret and bearer token | Environment only; token expires after five minutes; never log or commit. |
| Sensitive action | Ticket-close request and approval | Require just-in-time human confirmation, least privilege, and audit evidence in production. |

## Consequences and review conditions

The small command grammar reduces flexibility but makes routing reviewable and blocks free-form tool selection. A shared HMAC key is simple for a local lab but lacks user-level attribution, rotation workflow, and replay prevention. Before production: replace the shared key with managed workload identity or OAuth, use TLS, enforce user-scoped authorization, store tamper-evident audit events, and move approvals to a separate auditable service. This ADR describes the checked-in demo; it is not a production certification.
