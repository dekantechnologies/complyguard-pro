# -*- coding: utf-8 -*-
"""ComplyGuard Pro v1.0 — Unbuffered JSON-RPC 2.0 Stdio MCP Server"""
from __future__ import annotations
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from complyguard_pro import ReversiblePIIVault, scan_repo_for_aibom  # noqa: E402

_SESSION_VAULT = ReversiblePIIVault()

TOOLS = [
    {
        "name": "pseudonymize_prompt_pii",
        "description": "Checksum-verified (Luhn card, MOD-11 HKID/SG-NRIC, MOD-97 IBAN, US SSN, live API keys) reversible PII redactor before sending prompts/RAG chunks to cloud LLMs.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    },
    {
        "name": "rehydrate_llm_response",
        "description": "Losslessly restores [[PII_*]] placeholders in an LLM reply back to original local PII values.",
        "inputSchema": {
            "type": "object",
            "properties": {"llm_response": {"type": "string"}},
            "required": ["llm_response"],
        },
    },
    {
        "name": "generate_cyclonedx_aibom",
        "description": "Scans a local codebase offline to generate an OWASP CycloneDX v1.6 AI-BOM (ML-BOM) and EU AI Act (Aug 2026) risk classification.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "system_name": {"type": "string"},
            },
            "required": ["project_dir"],
        },
    },
]


def handle_rpc(req: dict) -> dict | None:
    method = req.get("method")
    rid = req.get("id")
    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "complyguard-pro-mcp", "version": "1.0.0"},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = req.get("params", {})
        name = params.get("name")
        args = params.get("arguments", {})
        if name == "pseudonymize_prompt_pii":
            res = _SESSION_VAULT.pseudonymize(str(args.get("text", "")))
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(res)}]}}
        if name == "rehydrate_llm_response":
            restored = _SESSION_VAULT.rehydrate(str(args.get("llm_response", "")))
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps({"restored_text": restored})}]}}
        if name == "generate_cyclonedx_aibom":
            rep = scan_repo_for_aibom(str(args.get("project_dir", ".")), str(args.get("system_name", "AI System")))
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(rep)}]}}
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown method: {method}"}}


def _read_rpc_message() -> dict | None:
    line = sys.stdin.readline()
    if not line:
        return None
    stripped = line.strip()
    if not stripped:
        return {}
    if stripped.lower().startswith("content-length:"):
        length = int(stripped.split(":", 1)[1].strip())
        while True:
            hdr = sys.stdin.readline()
            if not hdr or hdr in ("\r\n", "\n"):
                break
        body = sys.stdin.read(length)
        return json.loads(body) if body else None
    return json.loads(stripped)


def mcp_main() -> None:
    while True:
        msg = _read_rpc_message()
        if msg is None:
            break
        if not msg:
            continue
        resp = handle_rpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    mcp_main()
