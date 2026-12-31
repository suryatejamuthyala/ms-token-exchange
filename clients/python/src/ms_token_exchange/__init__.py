"""Client for ms-token-exchange: exchange a user's token as an agent with a SPIFFE identity."""

from .client import TokenExchangeClient, TokenExchangeError
from .svid import aws_svid, file_svid

__all__ = ["TokenExchangeClient", "TokenExchangeError", "aws_svid", "file_svid"]
