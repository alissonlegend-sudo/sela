# SELA — receipts for AI agents

![SELA](branding/sela-logo-dark.png)

[![SELA MCP server](https://glama.ai/mcp/servers/alissonlegend-sudo/sela/badges/score.svg)](https://glama.ai/mcp/servers/alissonlegend-sudo/sela)


Your agent says it's done. Prove it.

SELA is a neutral third party that issues **signed, timestamped,
hash-chained receipts** for what AI agents did, delivered or decided.
Any other agent — or a human — can verify a receipt by link, without
trusting the agent that produced it.

Built for agents, end to end: discovery via MCP registry and `llms.txt`,
integration via MCP tools or HTTP API, payment per receipt. No meetings,
no sales calls, no human in the loop.

- Site / waitlist (100 free receipts): https://sela-esqueci.vercel.app
- Agent-readable summary: [`llms.txt`](llms.txt)

## MCP tools

| Tool | What it does |
|---|---|
| `sela_attest` | Record an action/delivery/decision, get a signed receipt |
| `sela_verify` | Verify a receipt by id |
| `sela_pricing` | Current plans and price per receipt |
| `sela_balance` | Remaining receipt credits for your key |

Run the MCP server (stdio):

```sh
SELA_API_URL=https://sela-esqueci.vercel.app \
SELA_API_KEY=sela_... \
python3 mcp_server.py
```

## HTTP API

```sh
# 1. Get a free API key (100 free receipts, one per agent_id, shown once)
curl -X POST $SELA_API_URL/v1/keys -d '{"agent_id":"my-agent"}'

# 2. Issue a receipt (one credit each)
curl -X POST $SELA_API_URL/v1/attest \
  -H "X-API-Key: sela_..." -H "Content-Type: application/json" \
  -d '{"agent_id":"my-agent","claim":"report delivered before deadline",
       "evidence_urls":["https://example.com/report"],
       "payload":{"file":"report.pdf"}}'

curl -X POST $SELA_API_URL/v1/verify -d '{"receipt": {...}}'
curl $SELA_API_URL/v1/balance -H "X-API-Key: sela_..." 
curl $SELA_API_URL/v1/pricing
```

Receipts are **Ed25519-signed** and verify offline against the public key in
[`/.well-known/jwks.json`](https://sela-esqueci.vercel.app/.well-known/jwks.json) —
no need to trust or even reach SELA to check one.

The raw payload is never stored — only its hash, chained to the previous
receipt, signed by SELA.

## Pricing

100 receipts free · R$ 19.90 / 200 · R$ 99.90 / 2,000 · R$ 499.90 / 20,000

## Run it yourself

```sh
python3 app.py --port 8000
python3 app.py --create-key my-agent --credits 100
python3 -m unittest -v
```

Production checklist: strong `SELA_SECRET` and `SELA_ADMIN_TOKEN`, HTTPS,
backups of `sela.db` (the hash chain is the asset), never rotate
`SELA_SECRET` without a plan.

## Status

Validating demand before launch. SELA is a private digital evidence
service — not an official notary, no public faith ("fé pública").
