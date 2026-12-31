"""The pattern from the README and example: the model must never see a token."""

import pytest

pytest.importorskip("strands")

from strands import Agent, ToolContext, tool  # noqa: E402
from strands.models.model import Model  # noqa: E402


class ScriptedModel(Model):
    """Calls get_orders once, then answers. Records everything it was sent."""

    def __init__(self):
        self.seen = []

    def update_config(self, **config):
        pass

    def get_config(self):
        return {}

    async def structured_output(self, *args, **kwargs):
        yield {}

    async def stream(self, messages, tool_specs=None, system_prompt=None, **kwargs):
        self.seen.append(repr((messages, tool_specs, system_prompt)))
        yield {"messageStart": {"role": "assistant"}}
        if len(self.seen) == 1:
            yield {
                "contentBlockStart": {
                    "start": {"toolUse": {"toolUseId": "1", "name": "get_orders"}}
                }
            }
            yield {"contentBlockDelta": {"delta": {"toolUse": {"input": '{"status": "open"}'}}}}
            reason = "tool_use"
        else:
            yield {"contentBlockStart": {"start": {}}}
            yield {"contentBlockDelta": {"delta": {"text": "You have one open order."}}}
            reason = "end_turn"
        yield {"contentBlockStop": {}}
        yield {"messageStop": {"stopReason": reason}}


def test_the_tool_gets_the_user_token_and_the_model_does_not():
    received = []

    @tool(context=True)
    def get_orders(status: str, tool_context: ToolContext) -> str:
        """Get the user's orders.

        Args:
            status: Order status to filter by.
        """
        received.append((status, tool_context.invocation_state["user_token"]))
        return "order 7"

    model = ScriptedModel()
    agent = Agent(model=model, tools=[get_orders], callback_handler=None)
    result = agent("Show my open orders", invocation_state={"user_token": "SECRET"})

    assert received == [("open", "SECRET")]
    assert "one open order" in str(result)
    assert "order 7" in model.seen[1]
    assert "SECRET" not in "".join(model.seen)
