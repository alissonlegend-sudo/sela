#!/usr/bin/env python3
"""
Servidor MCP da SELA (stdio, JSON-RPC 2.0).
E assim que agentes descobrem e usam a SELA: como uma ferramenta.

Configuracao tipica num cliente MCP:
{
  "mcpServers": {
    "sela": {
      "command": "python3",
      "args": ["/caminho/para/sela/mcp_server.py"],
      "env": {"SELA_API_KEY": "sela_..."}
    }
  }
}
"""
import json
import os
import sys

import app

TOOLS = [
    {
        "name": "sela_attest",
        "description": (
            "Registra uma afirmacao/entrega/decisao na SELA e retorna um recibo "
            "assinado, com timestamp e hash encadeado, verificavel publicamente. "
            "Custa 1 credito. Use ao concluir uma tarefa, entregar um artefato "
            "ou tomar uma decisao que precise de prova posterior."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {"type": "string", "description": "identificador do agente"},
                "claim": {"type": "string", "description": "o que foi feito/entregue/decidido"},
                "evidence_urls": {"type": "array", "items": {"type": "string"}},
                "payload": {"description": "dados a selar (so o hash e guardado)"},
                "api_key": {"type": "string", "description": "opcional se SELA_API_KEY estiver no ambiente"},
            },
            "required": ["agent_id", "claim"],
        },
    },
    {
        "name": "sela_verify",
        "description": "Verifica publicamente um recibo da SELA pelo id. Nao custa credito.",
        "inputSchema": {
            "type": "object",
            "properties": {"receipt_id": {"type": "string"}},
            "required": ["receipt_id"],
        },
    },
    {
        "name": "sela_pricing",
        "description": "Mostra planos e precos da SELA (BRL por recibo).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "sela_balance",
        "description": "Mostra quantos creditos restam na chave configurada.",
        "inputSchema": {
            "type": "object",
            "properties": {"api_key": {"type": "string"}},
        },
    },
]


def call_tool(name: str, args: dict) -> dict:
    if name == "sela_pricing":
        return app.PRICING
    if name == "sela_verify":
        return app.verify_receipt(str(args.get("receipt_id", "")))
    api_key = str(args.get("api_key") or os.environ.get("SELA_API_KEY", ""))
    if name == "sela_balance":
        balance = app.key_balance(api_key)
        if not balance:
            raise ValueError("invalid or missing api key")
        return balance
    if name == "sela_attest":
        if not app.spend_credit(api_key):
            raise ValueError("no credits or invalid api key; see sela_pricing")
        try:
            return app.create_receipt(
                str(args.get("agent_id", "")),
                str(args.get("claim", "")),
                args.get("evidence_urls", []),
                args.get("payload"),
            )
        except Exception:
            app.refund_credit(api_key)
            raise
    raise ValueError(f"unknown tool: {name}")


def handle(message: dict):
    method = message.get("method", "")
    msg_id = message.get("id")
    if method == "initialize":
        result = {
            "protocolVersion": message.get("params", {}).get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "sela", "version": "0.2.0"},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = message.get("params", {})
        try:
            output = call_tool(params.get("name", ""), params.get("arguments", {}) or {})
            result = {
                "content": [{"type": "text", "text": json.dumps(output, ensure_ascii=False)}],
                "structuredContent": output,
                "isError": False,
            }
        except Exception as exc:
            result = {
                "content": [{"type": "text", "text": str(exc)}],
                "isError": True,
            }
    elif method.startswith("notifications/"):
        return None
    else:
        if msg_id is None:
            return None
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": -32601, "message": f"method not found: {method}"}}
    if msg_id is None:
        return None
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def main():
    app.init_db()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            response = handle(json.loads(line))
        except Exception as exc:
            response = {"jsonrpc": "2.0", "id": None,
                        "error": {"code": -32700, "message": str(exc)}}
        if response is not None:
            sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
