import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

import pytest

from ms_token_exchange import TokenExchangeClient, TokenExchangeError, aws_svid, file_svid


class FakeServer:
    """Records token requests and answers with `reply`: (status, body, headers)."""

    def __init__(self):
        self.requests = []
        self.reply = None
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                fake.requests.append((self.path, {k: v[0] for k, v in parse_qs(body).items()}))
                n = len(fake.requests)
                status, reply, headers = fake.reply or (
                    200,
                    json.dumps({"access_token": f"token-{n}", "expires_in": 900}),
                    {},
                )
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(reply.encode())

            def log_message(self, *args):
                pass

        self.http = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.http.server_port}"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()


@pytest.fixture
def server():
    fake = FakeServer()
    yield fake
    fake.http.shutdown()
    fake.http.server_close()


def client(server, **options):
    return TokenExchangeClient(
        server.url + "/", "orders-agent", lambda aud: f"svid:{aud}", **options
    )


def exchange(c, subject="user", audience="orders-api", scope="orders.read"):
    return c.exchange(subject, audience=audience, scope=scope)


def test_request(server):
    assert exchange(client(server)) == "token-1"
    path, form = server.requests[0]
    svid = f"svid:{server.url}"  # requested for the issuer, without the trailing slash
    assert path == "/oauth2/token"
    assert form == {
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "client_id": "orders-agent",
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe",
        "client_assertion": svid,
        "subject_token": "user",
        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "actor_token": svid,
        "actor_token_type": "urn:ietf:params:oauth:token-type:jwt",
        "audience": "orders-api",
        "scope": "orders.read",
    }


def test_tokens_are_reused_only_for_the_same_user_audience_and_scope(server):
    c = client(server)
    assert exchange(c) == exchange(c) == "token-1"
    assert exchange(c, subject="other-user") == "token-2"
    assert exchange(c, audience="other-api") == "token-3"
    assert exchange(c, scope="orders.write") == "token-4"
    assert exchange(c) == "token-1"


def test_tokens_close_to_expiry_are_not_reused(server):
    c = client(server, expiry_margin=900)
    assert [exchange(c), exchange(c)] == ["token-1", "token-2"]


def test_the_cache_is_bounded_and_holds_no_subject_tokens(server):
    c = client(server, max_cached=2)
    for user in ("secret-a", "secret-b", "secret-c"):
        exchange(c, subject=user)
    assert len(c._cache) == 2
    assert "secret" not in repr(c._cache)
    assert exchange(c, subject="secret-a") == "token-4"


def test_refusals_carry_the_oauth_error_and_are_not_cached(server):
    c = client(server)
    refusal = {"error": "invalid_target", "error_description": "not allowed"}
    server.reply = (400, json.dumps(refusal), {})
    with pytest.raises(TokenExchangeError, match="invalid_target: not allowed") as e:
        exchange(c)
    assert (e.value.error, e.value.status) == ("invalid_target", 400)
    server.reply = None
    assert exchange(c) == "token-2"


@pytest.mark.parametrize("reply", [(502, "<html>", {}), (200, "{}", {}), (200, "[]", {})])
def test_unusable_answers(server, reply):
    server.reply = reply
    with pytest.raises(TokenExchangeError, match="token exchange failed"):
        exchange(client(server))


def test_redirects_are_not_followed(server):
    server.reply = (307, "", {"Location": server.url + "/elsewhere"})
    with pytest.raises(TokenExchangeError, match="HTTP 307"):
        exchange(client(server))
    assert len(server.requests) == 1


def test_unreachable_server():
    c = TokenExchangeClient("http://127.0.0.1:1", "a", lambda aud: "svid")
    with pytest.raises(TokenExchangeError, match="could not reach"):
        exchange(c)


@pytest.mark.parametrize("url", ["http://auth.example.com", "auth.example.com", "ftp://localhost"])
def test_https_is_required(url):
    with pytest.raises(ValueError, match="https"):
        TokenExchangeClient(url, "a", lambda aud: "svid")


def test_an_empty_subject_token_is_refused(server):
    with pytest.raises(ValueError):
        exchange(client(server), subject="")


def test_request_consent(server):
    reply = {"consent_id": "c1", "consent_uri": "https://a/consent/c1", "expires_in": 600}
    server.reply = (200, json.dumps(reply), {})
    consent = client(server).request_consent(
        login_hint="alice", purpose="Briefing", scope="a b", audience="x y", days=7
    )
    assert (consent.consent_id, consent.uri, consent.expires_in) == tuple(reply.values())
    path, form = server.requests[0]
    assert path == "/oauth2/consent_request"
    assert form["client_assertion"] == f"svid:{server.url}"
    assert {k: form[k] for k in ("login_hint", "purpose", "scope", "audience", "days")} == {
        "login_hint": "alice",
        "purpose": "Briefing",
        "scope": "a b",
        "audience": "x y",
        "days": "7",
    }


def test_consent_tokens_are_never_cached(server):
    c = client(server)
    tokens = [c.exchange_consent("c1", audience="x", scope="a") for _ in range(2)]
    assert tokens == ["token-1", "token-2"]
    form = server.requests[0][1]
    assert form["subject_token"] == "c1"
    assert form["subject_token_type"] == "urn:x-token-exchange:token-type:consent"
    assert form["actor_token"] == f"svid:{server.url}"


def test_file_svid_is_read_every_time(tmp_path):
    path = tmp_path / "svid.jwt"
    source = file_svid(path)
    path.write_text("one\n")
    assert source("aud") == "one"
    path.write_text("two\n")
    assert source("aud") == "two"


def test_aws_svid_matches_the_sts_api(monkeypatch):
    boto3 = pytest.importorskip("boto3")
    from botocore.stub import Stubber

    # The stubber checks the parameters against the real STS API definition.
    sts = boto3.client(
        "sts", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x"
    )
    monkeypatch.setattr(boto3, "client", lambda name: sts)
    expected = {
        "TokenType": "JWT_SVID",
        "SigningAlgorithm": "RS256",
        "Audience": ["https://auth.example.com"],
        "DurationSeconds": 300,
    }
    with Stubber(sts) as stub:
        stub.add_response("get_web_identity_token", {"WebIdentityToken": "svid"}, expected)
        assert aws_svid("https://auth.example.com") == "svid"
