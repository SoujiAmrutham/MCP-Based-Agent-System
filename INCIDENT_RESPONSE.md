# Incident response runbook: prompt injection or tool poisoning

Use this runbook when a tool result contains instruction-like content, the MCP catalog changes unexpectedly, a response fails validation, or a user reports suspicious agent behavior.

## 1. Triage and preserve evidence

- Record UTC time, client/server versions, affected tool, request ID if available, and a redacted description of the event.
- Preserve relevant server and gateway logs. Do not copy bearer tokens, shared secrets, or unnecessary personal data into the incident record.
- Determine whether suspicious text was merely displayed or whether a write tool was called. Treat uncertainty about execution as a possible action.

## 2. Contain

- Stop the client session and disable the affected tool or server route. For suspected credential exposure, stop the server and rotate `MCP_SHARED_SECRET` before restarting.
- Revoke or invalidate outstanding tokens where the production identity system supports it. The lab tokens expire after five minutes; still rotate the shared secret after suspected compromise.
- If a destructive action may have occurred, suspend further writes and notify the system owner/operator immediately.

## 3. Investigate

- Compare the advertised tool catalog and schema against the reviewed list in `client.py` and this policy. Unexpected names, descriptions, schemas, or result content indicate possible poisoning or deployment drift.
- Trace the request through authorization, routing, validation, and tool execution. Check for calls made after the suspicious result and for repeated denials, malformed payloads, or approval bypass attempts.
- Identify the source record/tool version, impacted data, affected principals, and whether any secret or personal data left the trust boundary.

## 4. Eradicate and recover

- Remove or quarantine poisoned records/tool versions; deploy a known reviewed build and rotate affected credentials.
- Restore affected data from a verified source if it was modified. Keep write tools disabled until a reviewer confirms the approval and validation path.
- Re-enable with least privilege, monitor closely, and verify that tool inventory and expected response shape match the approved release.

## 5. Learn and notify

- Notify the security/system owner and affected stakeholders according to organizational incident policy, especially if secrets or personal data may have been disclosed.
- Document root cause, timeline, impact, containment, and corrective actions. Add a regression scenario for the injection/poisoning pattern and update the threat model and policy owners.

## Escalation triggers

Escalate immediately for any confirmed write without approval, secret/token disclosure, unexpected tool execution, evidence of a compromised server/client, or suspected customer data impact. When in doubt, contain writes first and preserve evidence.
