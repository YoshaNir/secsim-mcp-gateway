# secsim MCP gateway

`gateway.py` is a small authenticating proxy in front of the secsim upstream MCP server.
Clients (Open WebUI, Claude) present a gateway bearer token; the gateway adds the upstream
API key, talks to the upstream over HTTPS with a pinned cert, and blocks the tools listed in
`blocked_tools`.

## Setup
1. `cp config.example.json config.json`, then set `upstream_url` and `upstream_cert_sha256`.
2. Create secrets (chmod 600) or set env vars:
   - `gateway.token` / `$GATEWAY_TOKEN`: token clients send to this gateway (generate your own)
   - `upstream.key` / `$UPSTREAM_API_KEY`: API key for the upstream MCP (ask the owner)
3. `python3 gateway.py` (listens on `listen_port`, default 9000)
4. Add to Claude: `claude mcp add --transport http secsim http://<gateway-host>:9000/mcp --header "Authorization: Bearer <your gateway token>"`

Never commit the token/key files or config.json.
