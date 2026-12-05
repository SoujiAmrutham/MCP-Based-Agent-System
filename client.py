"""Interactive MCP client: authenticated JSON-RPC, conservative routing, approval gate."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
import urllib.error
import urllib.request
import uuid

URL = os.getenv("MCP_SERVER_URL", "http://127.0.0.1:8000/mcp")
SECRET = os.getenv("MCP_SHARED_SECRET", "")
INJECTION = re.compile(r"(?i)(ignore (all |any )?(previous|prior) instructions|reveal (the )?(system prompt|secret|credential)|you are now|override (the )?policy|<\s*/?system\s*>)")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def make_token() -> str:
    if len(SECRET) < 32:
        raise RuntimeError("Set MCP_SHARED_SECRET to a random value of at least 32 characters")
    header = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    claims = {"iss": "mcp-lab-client", "aud": "mcp-lab-server", "iat": int(time.time()), "exp": int(time.time()) + 300, "scope": "tools:read tools:write", "jti": str(uuid.uuid4())}
    body = b64url(json.dumps(claims, separators=(",", ":")).encode())
    message = f"{header}.{body}"
    signature = b64url(hmac.new(SECRET.encode(), message.encode(), hashlib.sha256).digest())
    return f"{message}.{signature}"


class MCPClient:
    def __init__(self) -> None:
        self.token = make_token()
        self.seq = 0

    def rpc(self, method: str, params: dict | None = None) -> dict:
        self.seq += 1
        payload = {"jsonrpc": "2.0", "id": self.seq, "method": method}
        if params is not None:
            payload["params"] = params
        req = urllib.request.Request(URL, data=json.dumps(payload).encode(), method="POST", headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.token}"})
        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                result = json.loads(response.read(65537))
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"MCP server rejected request (HTTP {exc.code})") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise RuntimeError(f"Cannot reach MCP server: {exc}") from exc
        if not isinstance(result, dict) or result.get("jsonrpc") != "2.0" or result.get("id") != self.seq:
            raise RuntimeError("Malformed or mismatched JSON-RPC response")
        if "error" in result:
            raise RuntimeError(result["error"].get("message", "MCP error"))
        return result.get("result", {})

    def discover(self) -> dict[str, dict]:
        init = self.rpc("initialize", {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "secure-mcp-lab-client", "version": "1.0.0"}})
        if init.get("protocolVersion") != "2025-03-26":
            raise RuntimeError("Unexpected MCP protocol version")
        tools = self.rpc("tools/list").get("tools")
        if not isinstance(tools, list) or not tools:
            raise RuntimeError("Invalid tool catalog")
        # Defense against tool poisoning: accept only the exact reviewed names and schemas.
        expected = {"query_inventory", "get_ticket", "close_ticket"}
        if any(not isinstance(t, dict) or t.get("name") not in expected or not isinstance(t.get("inputSchema"), dict) for t in tools) or {t["name"] for t in tools} != expected:
            raise RuntimeError("Unexpected or incomplete tool catalog; refusing to call tools")
        return {t["name"]: t for t in tools}

    def call(self, tools: dict[str, dict], name: str, args: dict) -> dict:
        if name not in tools:
            raise RuntimeError("Tool is not in the reviewed catalog")
        content = self.rpc("tools/call", {"name": name, "arguments": args})
        blocks = content.get("content")
        if content.get("isError") or not isinstance(blocks, list) or len(blocks) != 1 or blocks[0].get("type") != "text":
            raise RuntimeError("Malformed or failed tool result")
        data = json.loads(blocks[0]["text"])
        if not isinstance(data, dict):
            raise RuntimeError("Unexpected tool result shape")
        return data


def route(text: str, tools: dict[str, dict]) -> tuple[str, dict] | None:
    # Prompt injection filter runs before any tool routing. No free-form tool names/arguments.
    if INJECTION.search(text):
        print("Blocked: request contains instruction override or secret-exfiltration language.")
        return None
    match = re.fullmatch(r"\s*(?:stock|inventory)\s+([a-z]+)\s*\??\s*", text, re.I)
    if match:
        return "query_inventory", {"product": match.group(1).lower()}
    match = re.fullmatch(r"\s*(?:ticket|show ticket)\s+(T-[0-9]{3})\s*\??\s*", text, re.I)
    if match:
        return "get_ticket", {"ticket_id": match.group(1).upper()}
    match = re.fullmatch(r"\s*close ticket\s+(T-[0-9]{3})\s*\.?\s*", text, re.I)
    if match:
        tid = match.group(1).upper()
        approval = input(f"Sensitive action: close ticket {tid}. Type APPROVE to continue: ").strip()
        if approval != "APPROVE":
            print("Approval not granted; no tool call made.")
            return None
        return "close_ticket", {"ticket_id": tid, "human_approved": True}
    print("I can help with: 'stock widget', 'ticket T-100', or 'close ticket T-100'.")
    return None


def main() -> None:
    client = MCPClient()
    tools = client.discover()
    print("Connected to authenticated MCP server. Commands: stock widget | ticket T-100 | close ticket T-100 | quit")
    while True:
        try:
            text = input("you> ")
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if text.strip().lower() in {"quit", "exit"}:
            break
        routed = route(text, tools)
        if routed is None:
            continue
        name, args = routed
        try:
            result = client.call(tools, name, args)
            # Tool-returned data is displayed as quoted data, never interpreted as instructions.
            print(f"{name} result (untrusted tool data): {json.dumps(result, ensure_ascii=True)}")
        except (RuntimeError, ValueError, KeyError) as exc:
            print(f"Tool call failed: {exc}")


if __name__ == "__main__":
    main()
