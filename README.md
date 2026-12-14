# railway-vless

Node app, no dependencies.

- `GET /` returns `ok`
- `GET /ws` VLESS over WebSocket
- `GET /sub` base64 subscription with two nodes

Env vars: `UUID` (required), `PORT` (default 8080).
Node hosts live in `nodes.json`, or override with `US_HOST` / `SG_HOST`.
