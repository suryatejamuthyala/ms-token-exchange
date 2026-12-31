"""Where an agent gets its JWT-SVID.

A source is any callable that takes the audience and returns a JWT-SVID.
"""

from collections.abc import Callable
from pathlib import Path

SvidSource = Callable[[str], str]


def aws_svid(audience: str) -> str:
    """JWT-SVID from AWS STS, for workloads with an AWS agent and workload identity.

    On AgentCore Runtime, import ``bedrock_agentcore`` before the first call, so
    that boto3 picks up the credentials that carry the agent's identity.
    """
    import boto3

    response = boto3.client("sts").get_web_identity_token(
        TokenType="JWT_SVID",
        SigningAlgorithm="RS256",
        Audience=[audience],
        DurationSeconds=300,
    )
    return response["WebIdentityToken"]


def file_svid(path: str | Path) -> SvidSource:
    """JWT-SVID from a file that another process keeps fresh.

    The file is read on every call. Its SVID must have been requested for the
    authorization server's issuer as the only audience.
    """

    def read(_audience: str) -> str:
        return Path(path).read_text().strip()

    return read
