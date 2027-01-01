"""Client for ms-token-exchange: exchange a user's token as an agent with a SPIFFE identity."""

from .client import ConsentRequest, TokenExchangeClient, TokenExchangeError
from .svid import aws_svid, file_svid

__all__ = ["ConsentRequest", "TokenExchangeClient", "TokenExchangeError", "aws_svid", "file_svid"]
