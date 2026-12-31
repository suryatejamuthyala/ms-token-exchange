"""A Strands agent on AgentCore Runtime that calls an API on behalf of the user.

The user's token travels in invocation_state, so the model never sees it. The
runtime needs a JWT authorizer, and "Authorization" in its request header
allowlist.

    pip install "ms-token-exchange-client[aws,strands]" bedrock-agentcore
"""

import os

import requests
from bedrock_agentcore import BedrockAgentCoreApp  # before boto3, for the agent's identity
from strands import Agent, ToolContext, tool

from ms_token_exchange import TokenExchangeClient, aws_svid

ORDERS_API = os.environ.get("ORDERS_API", "https://orders.example.com")

app = BedrockAgentCoreApp()
tokens = TokenExchangeClient(
    os.environ.get("AUTH_SERVER", "https://auth.example.com"), "orders-agent", aws_svid
)


@tool(context=True)
def get_orders(status: str, tool_context: ToolContext) -> str:
    """Get the user's orders.

    Args:
        status: Order status to filter by.
    """
    token = tokens.exchange(
        tool_context.invocation_state["user_token"], audience="orders-api", scope="orders.read"
    )
    response = requests.get(
        f"{ORDERS_API}/orders",
        params={"status": status},
        headers={"Authorization": f"Bearer {token}"},
        timeout=10,
    )
    response.raise_for_status()
    return response.text


@app.entrypoint
def invoke(payload, context):
    headers = {k.lower(): v for k, v in (context.request_headers or {}).items()}
    user_token = headers["authorization"].removeprefix("Bearer ")
    # One agent per request, so that users never share a conversation.
    agent = Agent(tools=[get_orders])
    return {"result": str(agent(payload["prompt"], invocation_state={"user_token": user_token}))}


if __name__ == "__main__":
    app.run()
