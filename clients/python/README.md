# ms-token-exchange Python client

For AI agents and services that call an API on behalf of a user. The agent logs
in to [ms-token-exchange](../../README.md) with its SPIFFE JWT-SVID, so it holds
no secret, and exchanges the user's token for one that names both of them.

## Install

The package is not on PyPI. Install it from the repository:

```bash
pip install "ms-token-exchange-client[aws] @ git+https://github.com/suryatejamuthyala/ms-token-exchange#subdirectory=clients/python"
```

Leave out `[aws]` if you don't get your SVIDs from AWS STS.

## Use

```python
from ms_token_exchange import TokenExchangeClient, aws_svid

tokens = TokenExchangeClient("https://auth.example.com", "orders-agent", aws_svid)
token = tokens.exchange(user_token, audience="orders-api", scope="orders.read")
```

- The first argument must be the server's `ISSUER`.
- `orders-agent` is a client registered on the server with a `spiffe_id`, the token-exchange grant and `allow_delegation: true`. Turn on `require_own_actor` and `require_subject_audience` too; this client meets both as long as the user's token was requested for `orders-agent`.
- A refusal raises `TokenExchangeError`. Its `error` holds the OAuth code, such as `invalid_scope`.
- Create one client per agent and share it. It is thread-safe.

### Where the SVID comes from

| Source | Use |
|---|---|
| `aws_svid` | AWS agent and workload identity (preview), for example on AgentCore Runtime. The role needs `sts:GetWebIdentityToken`. |
| `file_svid(path)` | A file that another process keeps fresh |
| Your own function | Any callable that takes the audience and returns a JWT-SVID |

### Caching

Tokens are reused until 60 seconds before they expire, only for the same user
token, audience and scope. If a user's token is revoked, a cached token keeps
working until it expires. If you can't accept that, set `expiry_margin` to the
server's `ACCESS_TOKEN_TTL` or more, which turns caching off.

## Agents that run on a schedule

When the user is away there is no user token to exchange. Ask for a
[standing consent](../../README.md#10-standing-consent-for-scheduled-agents) once:

```python
consent = tokens.request_consent(
    login_hint="alice",
    purpose="Email you your meetings every morning",
    scope="calendar.read mail.send.self",
    audience="calendar-api mail-api",
    days=30,
)
print(consent.uri)  # send this link to the user, and store consent.consent_id
```

Then, on every run:

```python
token = tokens.exchange_consent(consent_id, audience="calendar-api", scope="calendar.read")
```

These tokens are never cached. Once the user revokes the consent or it ends, this
raises `TokenExchangeError` with `error` set to `invalid_grant`.

[`examples/agentcore_scheduled`](examples/agentcore_scheduled) is a complete
agent for AgentCore Runtime.

## Strands Agents

Do the exchange inside the tool. Pass the user's token in `invocation_state`,
which the model never sees:

```python
@tool(context=True)
def get_orders(status: str, tool_context: ToolContext) -> str:
    """Get the user's orders."""
    token = tokens.exchange(
        tool_context.invocation_state["user_token"], audience="orders-api", scope="orders.read"
    )
    ...


agent = Agent(tools=[get_orders])
agent("Show my open orders", invocation_state={"user_token": user_token})
```

[`examples/strands_agent.py`](examples/strands_agent.py) is a complete agent for
AgentCore Runtime.

For MCP tools, exchange the token first and create one MCP client per request.
Don't share it between users, because it carries one user's token:

```python
token = tokens.exchange(user_token, audience="orders-mcp", scope="orders.read")
mcp = MCPClient(
    lambda: streamablehttp_client(MCP_URL, headers={"Authorization": f"Bearer {token}"})
)
```

## Test

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check . && pytest
```
