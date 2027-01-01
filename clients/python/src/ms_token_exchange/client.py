"""RFC 8693 token exchange, authenticated with a SPIFFE JWT-SVID."""

import hashlib
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import requests

from .svid import SvidSource

_OAUTH = "urn:ietf:params:oauth"
_ACCESS_TOKEN = f"{_OAUTH}:token-type:access_token"
_CONSENT = "urn:x-token-exchange:token-type:consent"
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class TokenExchangeError(Exception):
    """The authorization server refused the exchange, or could not be reached.

    ``error`` is the OAuth error code, such as ``invalid_target``, when the
    server sent one.
    """

    def __init__(self, message: str, error: str | None = None, status: int | None = None):
        super().__init__(message)
        self.error = error
        self.status = status


@dataclass(frozen=True)
class ConsentRequest:
    """A consent that the user still has to approve at ``uri``."""

    consent_id: str
    uri: str
    expires_in: int


class TokenExchangeClient:
    """Exchanges user tokens for one agent. Safe to share between threads.

    ``auth_server`` must be the server's ``ISSUER``, because the SVID is
    requested for exactly that audience.
    """

    def __init__(
        self,
        auth_server: str,
        client_id: str,
        svid_source: SvidSource,
        *,
        timeout: float = 10,
        expiry_margin: float = 60,
        max_cached: int = 1024,
    ):
        self.auth_server = auth_server.rstrip("/")
        url = urlsplit(self.auth_server)
        if url.scheme != "https" and not (url.scheme == "http" and url.hostname in _LOCAL_HOSTS):
            raise ValueError("auth_server must use https, except on localhost")

        self.client_id = client_id
        self._svid_source = svid_source
        self._timeout = timeout
        self._margin = expiry_margin
        self._max_cached = max_cached
        self._cache: dict[tuple[str, str, str], tuple[str, float]] = {}
        self._lock = threading.Lock()

    def exchange(self, subject_token: str, *, audience: str, scope: str) -> str:
        """Returns a token for ``audience`` that names the user and this agent.

        Tokens are reused until shortly before they expire, only for the same
        subject token, audience and scope.
        """
        if not subject_token:
            raise ValueError("subject_token is required")

        # Hashed, so that the cache does not hold on to users' own tokens.
        key = (hashlib.sha256(subject_token.encode()).hexdigest(), audience, scope)

        with self._lock:
            token, good_until = self._cache.get(key, ("", 0.0))
        if time.monotonic() < good_until:
            return token

        requested_at = time.monotonic()
        token, expires_in = self._request(subject_token, audience, scope)
        self._store(key, token, requested_at + expires_in - self._margin)
        return token

    def request_consent(
        self, *, login_hint: str, purpose: str, scope: str, audience: str, days: int | None = None
    ) -> ConsentRequest:
        """Asks for permission to work for a user while they are away.

        Send the returned ``uri`` to the user, who can approve it for the next
        ten minutes. ``login_hint`` is their username, and nobody else can approve.
        ``audience`` may name several APIs, separated by spaces.
        """
        data = {"login_hint": login_hint, "purpose": purpose, "scope": scope, "audience": audience}
        if days is not None:
            data["days"] = str(days)

        svid = self._svid_source(self.auth_server)
        body = self._post("/oauth2/consent_request", svid, data, expect="consent_id")
        return ConsentRequest(body["consent_id"], body["consent_uri"], body["expires_in"])

    def exchange_consent(self, consent_id: str, *, audience: str, scope: str) -> str:
        """Returns a token for one API, based on a consent that the user approved.

        Never cached, so that a revoked consent stops the next run. Raises
        ``TokenExchangeError`` with ``error`` set to ``authorization_pending``,
        ``access_denied``, or ``invalid_grant`` once the consent has ended.
        """
        return self._request(consent_id, audience, scope, token_type=_CONSENT)[0]

    def _request(
        self, subject_token: str, audience: str, scope: str, token_type: str = _ACCESS_TOKEN
    ) -> tuple[str, float]:
        svid = self._svid_source(self.auth_server)
        data = {
            "grant_type": f"{_OAUTH}:grant-type:token-exchange",
            "subject_token": subject_token,
            "subject_token_type": token_type,
            # The SVID that logs the agent in also names it as the one acting.
            "actor_token": svid,
            "actor_token_type": f"{_OAUTH}:token-type:jwt",
            "audience": audience,
            "scope": scope,
        }
        body = self._post("/oauth2/token", svid, data, expect="access_token")
        return body["access_token"], float(body.get("expires_in", 0))

    def _post(self, path: str, svid: str, data: dict[str, str], *, expect: str) -> dict:
        login = {
            "client_id": self.client_id,
            "client_assertion_type": f"{_OAUTH}:client-assertion-type:jwt-spiffe",
            "client_assertion": svid,
        }
        try:
            response = requests.post(
                self.auth_server + path,
                data=login | data,
                timeout=self._timeout,
                # The body holds credentials, so never send it to another address.
                allow_redirects=False,
            )
        except requests.RequestException as e:
            raise TokenExchangeError(f"could not reach {self.auth_server}: {e}") from e

        try:
            body = response.json()
        except ValueError:
            body = {}
        if not isinstance(body, dict):
            body = {}

        if response.status_code != 200 or not body.get(expect):
            error = body.get("error")
            detail = body.get("error_description") or f"HTTP {response.status_code}"
            message = f"{error}: {detail}" if error else f"token exchange failed: {detail}"
            raise TokenExchangeError(message, error=error, status=response.status_code)

        return body

    def _store(self, key: tuple[str, str, str], token: str, good_until: float) -> None:
        now = time.monotonic()
        if good_until <= now:
            return
        with self._lock:
            self._cache = {k: v for k, v in self._cache.items() if v[1] > now}
            if len(self._cache) >= self._max_cached:
                self._cache.pop(next(iter(self._cache)))
            self._cache[key] = (token, good_until)
