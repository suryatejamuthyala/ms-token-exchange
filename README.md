# Multi Agent Token Exchange

An **OAuth 2.0 / OpenID Connect authorization server written in Elixir**. It
issues, refreshes, exchanges, introspects and revokes tokens. It covers every
mainstream grant type, including **PKCE**, **RFC 8693 Token Exchange** and the
Microsoft Entra ID–style **On-Behalf-Of** flow.

It is built on [Plug](https://hexdocs.pm/plug) +
[Bandit](https://hexdocs.pm/bandit) with [JOSE](https://hexdocs.pm/jose) for
JWTs. It doesn't use Phoenix or a database, so it's small, fast to boot and
easy to read.

> **Featured article:** [Your AI agents need their own identity: SPIFFE and OAuth in practice](https://medium.com/@suryatejamuthyala/your-ai-agents-need-their-own-identity-spiffe-and-oauth-in-practice-3e8e7385f2a2)
>
> How to authenticate AI agents without API keys, and how to prove which agent
> acted for which user. It runs this server with two agents, then shows the same
> flow on Amazon Bedrock AgentCore.

---

## Table of contents

1. [Features](#features)
2. [Architecture](#architecture)
3. [Project layout](#project-layout)
4. [Running locally](#running-locally)
5. [Demo clients and users](#demo-clients-and-users)
6. [Endpoints](#endpoints)
7. [Grant types: how to use each one](#grant-types-how-to-use-each-one)
   - [Authorization code + PKCE](#1-authorization-code--pkce)
   - [Client credentials](#2-client-credentials)
   - [Refresh token (rotation + reuse detection)](#3-refresh-token-rotation--reuse-detection)
   - [Resource owner password (legacy)](#4-resource-owner-password-legacy)
   - [Device authorization grant](#5-device-authorization-grant-rfc-8628)
   - [Token exchange (RFC 8693)](#6-token-exchange-rfc-8693)
   - [JWT bearer & On-Behalf-Of](#7-jwt-bearer-rfc-7523--on-behalf-of)
   - [Introspection, revocation, userinfo](#8-introspection-revocation-userinfo)
   - [SPIFFE workload identity](#9-spiffe-workload-identity)
   - [Standing consent for scheduled agents](#10-standing-consent-for-scheduled-agents)
8. [Token format](#token-format)
9. [Configuration](#configuration)
10. [Testing](#testing)
11. [Docker](#docker)
12. [CI/CD](#cicd)
13. [Production checklist](#production-checklist)
14. [Extending](#extending)
15. [Troubleshooting](#troubleshooting)
16. [License](#license)

---

## Features

| Capability | Spec | Grant type / endpoint |
|---|---|---|
| Authorization code | RFC 6749 §4.1 | `authorization_code` |
| PKCE (`S256`, `plain`) | RFC 7636 | `code_challenge` / `code_verifier` |
| Client credentials | RFC 6749 §4.4 | `client_credentials` |
| Refresh token with rotation and reuse detection | RFC 6749 §6, OAuth 2.0 Security BCP | `refresh_token` |
| Resource owner password (legacy) | RFC 6749 §4.3 | `password` |
| Device authorization grant | RFC 8628 | `urn:ietf:params:oauth:grant-type:device_code` |
| Token exchange (impersonation and delegation) | RFC 8693 | `urn:ietf:params:oauth:grant-type:token-exchange` |
| JWT bearer assertion | RFC 7523 | `urn:ietf:params:oauth:grant-type:jwt-bearer` |
| On-Behalf-Of (Entra ID style) | RFC 7523 + `requested_token_use=on_behalf_of` | `urn:ietf:params:oauth:grant-type:jwt-bearer` |
| JWT access tokens | RFC 9068 (`typ: at+jwt`) | RS256 |
| OpenID Connect ID tokens + userinfo | OIDC Core 1.0 | `openid` scope |
| Discovery metadata | RFC 8414 / OIDC Discovery | `/.well-known/*` |
| JWKS | RFC 7517 | `/.well-known/jwks.json` |
| Introspection | RFC 7662 | `/oauth2/introspect` |
| Revocation | RFC 7009 | `/oauth2/revoke` |
| Resource indicators / audience | RFC 8707 | `audience`, `resource` params |
| Authorization response `iss` | RFC 9207 | added to every redirect |
| Client auth | RFC 6749 §2.3 | `client_secret_basic`, `client_secret_post`, `none` |
| SPIFFE client auth (JWT-SVID) | [draft-ietf-oauth-spiffe-client-auth](https://datatracker.ietf.org/doc/draft-ietf-oauth-spiffe-client-auth/) | `spiffe_jwt` |
| Standing consent for unattended agents | RFC 8693 with a custom token type | `/oauth2/consent_request`, `/consents` |
| Trusted external issuers | — | Accepts tokens from other IdPs as subject, actor or assertion |

Security behaviour that's built in:

- PKCE is **mandatory for public clients**. A `code_verifier` sent without a registered challenge is rejected, which blocks PKCE downgrade.
- Authorization codes are **single use**. If a code is replayed, the refresh-token family issued from it is revoked.
- Refresh tokens **rotate** on every use. If a rotated token is replayed, the whole family is revoked.
- Redirect URIs must **match exactly**. Unknown clients or redirect URIs get an error page instead of a redirect, so the server can't be used as an open redirector.
- Secrets and PKCE values are compared in constant time. Passwords are hashed with PBKDF2-SHA256.
- Token responses are sent with `Cache-Control: no-store`, and HTML pages with `X-Frame-Options: DENY`.
- Revoked access tokens go on a `jti` deny-list that introspection, userinfo and token exchange all check.

---

## Architecture

```
                ┌──────────────────────────── TokenExchange.Web.Router (Plug) ───────────────────────────┐
 HTTP ─────────►│ CORS → match → Plug.Parsers (form/json) → dispatch                                       │
 (Bandit)       └──────┬───────────────┬──────────────────┬───────────────┬──────────────┬───────────────┘
                       │               │                  │               │              │
              /oauth2/authorize   /oauth2/token   /oauth2/device_*   /introspect     /.well-known/*
                       │               │            /device           /revoke          /userinfo
                       ▼               ▼                  ▼               ▼              ▼
              Web.Authorize     ClientAuth ──►      Device          Introspection    Discovery / Keys
              (login+consent,   Grants (dispatch)                                     Users
               PKCE checks)       │
                                  ├─ AuthorizationCode ─┐
                                  ├─ ClientCredentials  │
                                  ├─ RefreshToken       │      ┌──────────────┐
                                  ├─ Password           ├────► │   Tokens     │  sign / verify JWT (JOSE)
                                  ├─ DeviceCode         │      │              │  trusted issuers' JWKS
                                  ├─ TokenExchange      │      └──────┬───────┘
                                  └─ JwtBearer (OBO) ───┘             │
                                                                      ▼
                                   Store (GenServer + ETS: codes, refresh families, device codes, revoked jti)
                                   Keys (RSA key in :persistent_term)   Clients / Users (config → :persistent_term)
```

- **Supervision tree:** `TokenExchange.Application` loads keys, clients and users. It then starts `TokenExchange.Store`, which owns the ETS tables and sweeps expired entries every 30 s, and `TokenExchange.Spiffe.Bundles`, which keeps SPIFFE trust bundles fresh. Last it starts `Bandit`, unless `server: false` (as in tests).
- **Grants** implement the `TokenExchange.Grants.Grant` behaviour (`grant_type/0` and `handle/2`). The dispatcher checks that the authenticated client may use the requested grant before calling the handler.
- **Storage** is node-local ETS. That's fine for a single instance or for development. For multiple replicas, see [Extending](#extending).

---

## Project layout

```
.
├── config/
│   ├── config.exs              # defaults + demo clients/users
│   ├── dev.exs / test.exs / prod.exs
│   ├── runtime.exs             # environment variables (releases, Docker)
│   └── examples/               # clients, trusted_issuers, spiffe_trust_domains templates
├── lib/
│   ├── token_exchange.ex
│   └── token_exchange/
│       ├── application.ex      # supervision tree
│       ├── config.ex           # config accessors
│       ├── keys.ex             # RSA signing key + JWKS
│       ├── store.ex            # ETS storage + expiry sweeper
│       ├── clients.ex          # client registry
│       ├── users.ex            # demo user directory
│       ├── client_auth.ex      # client_secret_basic / post / spiffe_jwt / none
│       ├── spiffe/             # SPIFFE IDs, trust bundles, JWT-SVID validation
│       ├── consents.ex         # standing consents, kept in a file
│       ├── pkce.ex             # RFC 7636
│       ├── scope.ex            # scope parsing / down-scoping
│       ├── tokens.ex           # JWT issue + verify, refresh tokens
│       ├── device.ex           # RFC 8628 device authorization
│       ├── introspection.ex    # RFC 7662 / RFC 7009
│       ├── discovery.ex        # RFC 8414 metadata
│       ├── oauth_error.ex
│       ├── grants.ex           # grant dispatcher
│       ├── grants/             # one module per grant type
│       └── web/                # router, authorize endpoint, HTML views
├── test/                       # ExUnit suites (144 tests)
├── clients/python/             # Python client for agents (Strands, AgentCore)
├── scripts/
│   ├── demo.sh                 # curl walkthrough of every flow
│   └── gen_key.sh              # generate a persistent RSA signing key
├── Dockerfile                  # multi-stage mix release image
├── docker-compose.yml
└── .github/workflows/ci.yml
```

---

## Running locally

### Prerequisites

| Tool | Version | Notes |
|---|---|---|
| Erlang/OTP | **26 or 27** | `jose` requires OTP 26+ |
| Elixir | **1.15+** (tested with 1.17 and 1.18) | |
| `curl`, `jq`, `openssl` | any | only needed for `scripts/demo.sh` |

The repo ships a `.tool-versions` file. With [asdf](https://asdf-vm.com) or
[mise](https://mise.jdx.dev), run:

```bash
asdf install        # or: mise install
```

On macOS with Homebrew, `brew install elixir` installs a compatible Elixir and OTP.

### 1. Install dependencies

```bash
mix local.hex --force && mix local.rebar --force
```

```bash
mix deps.get
```

### 2. Start the server

```bash
mix run --no-halt
```

Or start it inside an interactive shell:

```bash
iex -S mix
```

The server listens on `http://localhost:4000`. Check that it's up:

```bash
curl -s http://localhost:4000/.well-known/openid-configuration | jq
```

By default the server **generates a new RSA key at every boot**, so tokens
stop verifying after a restart. To keep the same key across restarts:

```bash
./scripts/gen_key.sh                          # writes priv/keys/signing_key.pem (git-ignored)
```

```bash
SIGNING_KEY_PATH=priv/keys/signing_key.pem mix run --no-halt
```

### 3. Run the end-to-end demo

With the server running, in another terminal:

```bash
./scripts/demo.sh                 # defaults to http://localhost:4000
```

The script runs client credentials, authorization code + PKCE, refresh
rotation and reuse detection, password, the device flow, token exchange
(impersonation and delegation), On-Behalf-Of, introspection, revocation and
userinfo. It prints the decoded claims at each step.

### 4. Try the browser login page

Open this URL in a browser and sign in as `alice` / `password123`:

```
http://localhost:4000/oauth2/authorize?response_type=code&client_id=web-client&redirect_uri=http://localhost:3000/callback&scope=openid%20profile&state=abc
```

You'll be redirected to `http://localhost:3000/callback?code=...&state=abc&iss=...`.
Nothing needs to be listening on port 3000: copy the `code` from the address bar.

### 5. Build a production release locally

```bash
MIX_ENV=prod mix release
```

```bash
PORT=4000 ISSUER=http://localhost:4000 _build/prod/rel/token_exchange/bin/token_exchange start
```

---

## Demo clients and users

These are defined in `config/config.exs`. Replace them for any real use (see
[Configuration](#configuration)).

| client_id | Secret | Type | Grants | Notes |
|---|---|---|---|---|
| `spa-client` | — | public | `authorization_code`, `refresh_token` | PKCE required; redirect `http://localhost:3000/callback` |
| `web-client` | `web-secret` | confidential | `authorization_code`, `refresh_token` | PKCE optional |
| `service-client` | `service-secret` | confidential | `client_credentials`, `token-exchange`, `jwt-bearer` | exchange audiences: `downstream-api`, `orders-api` |
| `cli-client` | — | public | `device_code`, `refresh_token` | |
| `legacy-client` | `legacy-secret` | confidential | `password`, `refresh_token` | |

| Username | Password | `sub` |
|---|---|---|
| `alice` | `password123` | `user-alice` |
| `bob` | `password123` | `user-bob` |

---

## Endpoints

| Method | Path | Description |
|---|---|---|
| GET | `/health` | Liveness probe. Returns `{"status":"ok"}`. |
| GET | `/.well-known/openid-configuration` | OIDC discovery |
| GET | `/.well-known/oauth-authorization-server` | RFC 8414 metadata (same document) |
| GET | `/.well-known/jwks.json` | Public signing keys |
| GET | `/oauth2/authorize` | Validates the request and shows the login + consent page |
| POST | `/oauth2/authorize` | Submits credentials and the allow/deny decision, then redirects with `code` |
| POST | `/oauth2/token` | Token endpoint for **all** grant types |
| POST | `/oauth2/device_authorization` | Starts the device flow |
| GET/POST | `/device` | Page where the user enters the device code |
| POST | `/oauth2/consent_request` | An agent asks for standing consent (client auth required) |
| GET/POST | `/consent/:id` | Page where the user allows or denies it |
| GET/POST | `/consents` | Page where users see and remove their agents' access |
| POST | `/oauth2/introspect` | Token introspection (client auth required) |
| POST | `/oauth2/revoke` | Token revocation (client auth required) |
| GET/POST | `/userinfo` | OIDC userinfo (Bearer token with the `openid` scope) |

Error responses follow RFC 6749 §5.2: `{"error": "...", "error_description": "..."}`.
Client-authentication failures return `401` with a `WWW-Authenticate` header.

---

## Grant types: how to use each one

All examples assume `BASE=http://localhost:4000`.

### 1. Authorization code + PKCE

![Authorization code flow with PKCE: the app creates a verifier and challenge, sends the user to /oauth2/authorize, receives a code by redirect, and swaps the code and verifier for tokens at /oauth2/token](docs/images/authorization-code-pkce.svg)

Generate a PKCE pair:

```bash
VERIFIER=$(openssl rand -base64 48 | tr -d '=+/\n' | cut -c1-64)
CHALLENGE=$(printf '%s' "$VERIFIER" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=\n')
```

Send the user to the authorization endpoint:

```
$BASE/oauth2/authorize?response_type=code&client_id=spa-client
  &redirect_uri=http://localhost:3000/callback
  &scope=openid%20profile%20offline_access%20api.read
  &state=xyz&nonce=abc
  &code_challenge=$CHALLENGE&code_challenge_method=S256
```

Redeem the code:

```bash
curl -s $BASE/oauth2/token \
  -d grant_type=authorization_code -d client_id=spa-client \
  -d redirect_uri=http://localhost:3000/callback \
  --data-urlencode code="$CODE" --data-urlencode code_verifier="$VERIFIER" | jq
```

How it behaves:

- A refresh token is issued only when the client allows `refresh_token` and the user granted `offline_access`.
- An `id_token` is issued when `openid` is granted. It includes `nonce`, `auth_time` and `at_hash`.
- You can pass an optional `audience` on the authorize request. It becomes the access token's `aud`.

### 2. Client credentials

```bash
curl -s -u service-client:service-secret $BASE/oauth2/token \
  -d grant_type=client_credentials -d scope=api.read -d audience=orders-api | jq
```

- `sub` is the `client_id`. No refresh token or ID token is issued.
- If you omit `scope`, the token gets every scope the client is allowed, except `openid` and `offline_access`.

### 3. Refresh token (rotation + reuse detection)

```bash
curl -s $BASE/oauth2/token -d grant_type=refresh_token -d client_id=spa-client \
  --data-urlencode refresh_token="$RT" [-d scope="api.read"] | jq
```

- Each use returns a **new** refresh token and invalidates the old one.
- If an already-rotated refresh token is replayed, the server returns `invalid_grant` and **revokes every token in the family**.
- `scope` can narrow the grant but never widen it.

### 4. Resource owner password (legacy)

```bash
curl -s -u legacy-client:legacy-secret $BASE/oauth2/token \
  -d grant_type=password -d username=alice -d password=password123 \
  -d "scope=openid offline_access api.read" | jq
```

> OAuth 2.1 removes this grant. Use it only to migrate first-party legacy clients.

### 5. Device authorization grant (RFC 8628)

```bash
# 1. The device asks for a code
curl -s $BASE/oauth2/device_authorization -d client_id=cli-client \
  -d "scope=openid profile offline_access" | jq
# -> device_code, user_code (e.g. "BCDF-GHJK"), verification_uri, verification_uri_complete, interval

# 2. The user opens verification_uri, enters user_code, signs in and approves

# 3. The device polls every `interval` seconds
curl -s $BASE/oauth2/token -d grant_type=urn:ietf:params:oauth:grant-type:device_code \
  -d client_id=cli-client --data-urlencode device_code="$DEVICE_CODE" | jq
```

While polling, the device gets one of these errors:

| Error | Meaning |
|---|---|
| `authorization_pending` | The user hasn't approved or denied yet. |
| `slow_down` | The device polled too fast. The interval increases by 5 s. |
| `access_denied` | The user denied the request. |
| `expired_token` | The device code expired. Start the flow again. |

User codes use only consonants (`BCDFGHJKLMNPQRSTVWXZ`) and accept any case,
with or without the dash.

### 6. Token exchange (RFC 8693)

A backend service trades a token it received for a new token aimed at
another service.

![Token exchange: API A receives the user's access token, sends it to /oauth2/token with an optional actor token, gets a new token for API B, and calls API B with it](docs/images/token-exchange.svg)

**Impersonation** (no actor token). The new token looks like the user's own
token, re-targeted at the new audience:

```bash
curl -s -u service-client:service-secret $BASE/oauth2/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode subject_token="$USER_AT" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d audience=downstream-api -d scope=api.read | jq
```

**Delegation** (with an actor token). The new token records who is acting in
the `act` claim:

```bash
curl -s -u service-client:service-secret $BASE/oauth2/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode subject_token="$USER_AT" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  --data-urlencode actor_token="$SERVICE_AT" \
  -d actor_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d audience=orders-api | jq
# access token claims: { "sub": "user-alice", "act": { "sub": "service-client" }, ... }
```

| Parameter | Supported values |
|---|---|
| `subject_token_type` / `actor_token_type` | `urn:ietf:params:oauth:token-type:access_token`, `…:jwt` (also for [JWT-SVIDs](#9-spiffe-workload-identity)), `…:id_token` |
| `requested_token_type` | `…:access_token` (default; `token_type: Bearer`), `…:jwt` (`token_type: N_A`) |
| `audience` / `resource` | Must be in the client's `token_exchange.allowed_audiences` |
| `scope` | Must be a subset of the subject token's scope and the client's scopes (down-scoping) |

Policy is configured per client in `token_exchange`:

```elixir
token_exchange: %{
  allowed_audiences: ["downstream-api", "orders-api"],
  allow_impersonation: true,       # exchanges without actor_token
  allow_delegation: true,          # exchanges with actor_token
  require_own_actor: true,         # default false
  require_subject_audience: true   # default false
}
```

The last two bind the tokens to the client that sends them. They are off by
default so that existing clients keep working. **Turn both on for new clients,
and for every AI agent:**

| Setting | What it requires | What it stops |
|---|---|---|
| `require_own_actor` | `actor_token` is the client's own: the JWT-SVID of the workload that logged in, or an access token from its own `client_credentials` request | Naming another agent as the actor with a token taken from it |
| `require_subject_audience` | The `aud` of `subject_token` includes the client's `client_id` (a JWT-SVID must be the client's own) | Exchanging a user token that was meant for another service |

With `require_subject_audience`, the caller has to request the user's token for
this client, for example with `audience=planner-agent`.

Additional rules:

- **`may_act`**: if the subject token carries a `may_act` claim, the actor's `sub` must match it.
- **Actor chains**: when you exchange a token that already has `act`, the prior actor is nested: `{"sub": "B", "act": {"sub": "A"}}`.
- **External tokens**: subject and actor tokens from a [trusted issuer](#trusted-external-issuers) are accepted. The issued token gets a `subject_iss` claim recording where the subject came from.

### 7. JWT bearer (RFC 7523) & On-Behalf-Of

**On-Behalf-Of** works the same way as Microsoft Entra ID. A middle-tier API
receives a user token whose `aud` is the API itself, and exchanges it for a
token to call a downstream API on the user's behalf.

```bash
# The user's token must be addressed to the middle tier (aud = service-client)
USER_AT=$(curl -s -u legacy-client:legacy-secret $BASE/oauth2/token -d grant_type=password \
  -d username=alice -d password=password123 -d scope=api.read -d audience=service-client | jq -r .access_token)

curl -s -u service-client:service-secret $BASE/oauth2/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
  -d requested_token_use=on_behalf_of \
  --data-urlencode assertion="$USER_AT" \
  -d scope=downstream.read -d audience=downstream-api | jq
# claims: { "sub": "user-alice", "act": {"sub": "service-client"}, "aud": "downstream-api", "scope": "downstream.read" }
```

- The `assertion`'s `aud` **must** include the calling client's `client_id`.
- App-only tokens (where `sub == client_id`) are rejected. OBO requires a user.
- Only confidential clients can use OBO. A refresh token is returned when `offline_access` is granted.

**Plain RFC 7523 assertion grant** (no `requested_token_use`): a JWT signed by
a trusted issuer, with `aud` set to this server's issuer or token endpoint.
Its `sub` becomes the subject of the issued token.

```bash
curl -s -u service-client:service-secret $BASE/oauth2/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
  --data-urlencode assertion="$PARTNER_SIGNED_JWT" -d scope=api.read | jq
```

### 8. Introspection, revocation, userinfo

```bash
# Introspect (any authenticated client; refresh tokens only by their own client)
curl -s -u service-client:service-secret $BASE/oauth2/introspect --data-urlencode token="$AT" | jq

# Revoke: an access token is deny-listed by jti; a refresh token revokes its whole family
curl -s -u spa-client: $BASE/oauth2/revoke --data-urlencode token="$RT"

# Userinfo
curl -s -H "Authorization: Bearer $AT" $BASE/userinfo | jq
```

Revocation always returns `200` (RFC 7009 §2.2), and a client can only revoke
tokens that were issued to it.

### 9. SPIFFE workload identity

A workload that has a [SPIFFE](https://spiffe.io) identity (from SPIRE, for
example) can authenticate with its **JWT-SVID** instead of a `client_secret`.
There is then no long-lived secret to distribute or rotate.

![SPIFFE workload identity: the server reads the trust bundle, the workload gets a JWT-SVID from the SPIRE agent and sends it to /oauth2/token, and the server checks it and returns an access token](docs/images/spiffe-workload-identity.svg)

**1. Trust a domain.** Point `SPIFFE_TRUST_DOMAINS_PATH` at a JSON file:

```json
[{ "trust_domain": "example.org", "bundle_endpoint": "https://spire.example.org/bundle" }]
```

Give each trust domain exactly one bundle source:

| Field | Use |
|---|---|
| `bundle_endpoint` | An `https://` SPIFFE bundle endpoint (`https_web` profile). Its certificate must chain to a CA in the system trust store. |
| `bundle_path` | A file, such as the output of `spire-server bundle show -format spiffe`. |
| `bundle` | The bundle document, inline. |

Endpoints and files are re-read at the bundle's `spiffe_refresh_hint` (clamped
to 10 s–1 h), or every 5 minutes without one. If a refresh fails, the last good
bundle stays in use and a warning is logged.

**2. Register the client** with a `spiffe_id`. No `client_secret` is needed:

```json
{ "client_id": "inventory-service", "spiffe_id": "spiffe://example.org/ns/prod/sa/inventory",
  "grant_types": ["client_credentials"], "scopes": ["api.read"] }
```

- A `spiffe_id` ending in `/*` accepts every workload below that path. Issued tokens then name only the client, not which workload called, so prefer exact IDs.
- A client can have both a `spiffe_id` and a `client_secret` during a migration. Remove the secret when you're done, because it keeps working until then.

**3. Authenticate.** The SVID's audience must be exactly this server's `ISSUER`:

```bash
SVID=$(spire-agent api fetch jwt -audience "$ISSUER" -output json | jq -r '.[0].svids[0].svid')

curl -s $BASE/oauth2/token -d grant_type=client_credentials -d client_id=inventory-service \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-spiffe \
  --data-urlencode client_assertion="$SVID" | jq
```

This works for every endpoint and grant that authenticates a client.
`client_id` can be left out only when the client is registered with its SPIFFE
ID as the `client_id`.

**Token exchange.** A JWT-SVID is also accepted as `actor_token` or
`subject_token`, with type `urn:ietf:params:oauth:token-type:jwt`. As an actor,
the workload's SPIFFE ID is recorded in the issued token:

```json
{ "sub": "user-alice", "act": { "sub": "spiffe://example.org/ns/prod/sa/orders", "iss": "spiffe://example.org" } }
```

A workload is never treated as a user, so On-Behalf-Of rejects tokens whose
`sub` is a SPIFFE ID.

**Python agents.** [`clients/python`](clients/python) wraps this exchange for
agents written in Python, with an example for Strands Agents on Amazon Bedrock
AgentCore. It talks to this server over HTTP only.

Limits to know about:

- Only JWT-SVIDs are supported. X.509-SVIDs need mutual TLS, which this server doesn't terminate.
- JWT-SVIDs are bearer tokens and can be replayed until they expire. Keep their TTL short and use TLS.

### 10. Standing consent for scheduled agents

Some agents work while the user is away: a briefing every morning, or a daily
portfolio check. There is no user token to exchange at that moment. With a
standing consent the user approves the job once, and the agent can then get
short-lived tokens for it until the consent ends.

![Standing consent: the agent asks for consent, the user signs in and allows it once, and every morning the agent exchanges the consent ID and its JWT-SVID for a short token per API](docs/images/standing-consent.svg)

**1. Allow the client to ask.** Only the scopes listed here can ever be used
unattended, so leave out anything risky, such as trading:

```json
{
  "client_id": "scheduled-agent",
  "name": "Scheduled agent",
  "spiffe_id": "spiffe://example.org/agents/scheduled",
  "grant_types": ["urn:ietf:params:oauth:grant-type:token-exchange"],
  "scopes": ["calendar.read", "mail.send.self"],
  "scope_descriptions": {
    "calendar.read": "Read your meetings",
    "mail.send.self": "Send email to you, and nobody else"
  },
  "token_exchange": {
    "allowed_audiences": ["calendar-api", "mail-api"],
    "allow_delegation": true,
    "require_own_actor": true,
    "require_subject_audience": true,
    "standing_consent": { "scopes": ["calendar.read", "mail.send.self"], "max_days": 90 }
  }
}
```

**2. Ask the user.** The agent authenticates and says what it wants:

```bash
ASSERT=urn:ietf:params:oauth:client-assertion-type:jwt-spiffe

curl -s $BASE/oauth2/consent_request -d client_id=scheduled-agent \
  -d client_assertion_type=$ASSERT --data-urlencode client_assertion="$SVID" \
  -d login_hint=alice -d days=30 \
  --data-urlencode purpose="Email you your meetings every morning" \
  -d "scope=calendar.read mail.send.self" -d "audience=calendar-api mail-api" | jq
# { "consent_id": "...", "consent_uri": "http://localhost:4000/consent/...", "expires_in": 600 }
```

Send `consent_uri` to the user. They have ten minutes to sign in and choose.
Only the user named in `login_hint` can approve.

**3. Work without the user.** The consent ID takes the place of the user's token:

```bash
curl -s $BASE/oauth2/token -d client_id=scheduled-agent \
  -d client_assertion_type=$ASSERT --data-urlencode client_assertion="$SVID" \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode subject_token="$CONSENT_ID" \
  -d subject_token_type=urn:x-token-exchange:token-type:consent \
  --data-urlencode actor_token="$SVID" \
  -d actor_token_type=urn:ietf:params:oauth:token-type:jwt \
  -d audience=calendar-api -d scope=calendar.read | jq
```

The token names the user (`sub`), the agent (`act`) and the consent
(`consent_id`), so an API can tell an unattended call from one where the user is
present. Until the user decides, the answer is `authorization_pending`.

**4. Let the user stop it.** On `/consents` users see each agent's purpose,
permissions, end date and last use, and can remove access.

What keeps it limited:

- The consent ID is not a secret. It works only for the client that asked, after that client has logged in with its own identity.
- Scopes, audiences and the end date are fixed when the user approves. Using a consent never extends it. Removing a scope from the client's policy also removes it from existing consents.
- Each token is for exactly one audience. There is no refresh token, and On-Behalf-Of refuses these tokens because it could widen them.
- Revoking stops new tokens at once, and introspection reports issued ones as inactive. An API that only checks the signature accepts an issued token until it expires, 15 minutes at most by default.

The token type `urn:x-token-exchange:token-type:consent` and the consent
endpoints are specific to this server. RFC 8693 allows other token types, but no
standard covers this exact flow. Consents live on a single node, like the rest of
the state.

[`clients/python/examples/agentcore_scheduled`](clients/python/examples/agentcore_scheduled)
is a complete agent for Amazon Bedrock AgentCore with two jobs: a morning briefing
and a portfolio check.

---

## Token format

Access token (JWT, header `{"alg":"RS256","typ":"at+jwt","kid":"<thumbprint>"}`):

```json
{
  "iss": "http://localhost:4000",
  "sub": "user-alice",
  "aud": "downstream-api",
  "client_id": "service-client",
  "scope": "api.read",
  "iat": 1700000000, "nbf": 1700000000, "exp": 1700000900,
  "jti": "Zq0…",
  "act": { "sub": "service-client" }
}
```

Resource servers should validate tokens like this:

1. Fetch the keys from `/.well-known/jwks.json` and match on `kid`.
2. Check `iss`, `aud`, `exp` and `nbf`.
3. Make authorization decisions from `scope`. Use `act` for audit, or to refuse delegated tokens.
4. To pick up revocation before `exp`, call `/oauth2/introspect`.

Refresh tokens are opaque 256-bit random strings stored on the server.

---

## Configuration

### Environment variables (`config/runtime.exs`)

| Variable | Default | Description |
|---|---|---|
| `PORT` | `4000` | HTTP port |
| `ISSUER` | `http://localhost:4000` | `iss` claim and base URL in discovery. **Must be the public URL.** |
| `SIGNING_KEY_PATH` | *(none: ephemeral key)* | PEM RSA private key used to sign JWTs |
| `ACCESS_TOKEN_TTL` | `900` | Seconds |
| `REFRESH_TOKEN_TTL` | `2592000` | Seconds (30 days) |
| `AUTHORIZATION_CODE_TTL` | `60` | Seconds |
| `DEVICE_CODE_TTL` | `600` | Seconds |
| `CLIENTS_CONFIG_PATH` | — | JSON file that **replaces** the demo clients |
| `TRUSTED_ISSUERS_PATH` | — | JSON file listing external issuers and their JWKS |
| `CONSENT_STORE_PATH` | — | File that keeps [standing consents](#10-standing-consent-for-scheduled-agents) across restarts. Without it they are kept in memory only. |
| `SPIFFE_TRUST_DOMAINS_PATH` | — | JSON file listing [SPIFFE trust domains](#9-spiffe-workload-identity) and their bundles |

Other settings live in `config/config.exs`: `id_token_ttl`, `device_poll_interval`,
`pkce_methods` (set `["S256"]` to forbid `plain`) and `cors_origins`.

### Clients

The JSON schema matches the Elixir maps in `config/config.exs`. See
`config/examples/clients.json`:

```json
{
  "client_id": "orders-service",
  "client_secret": "change-me",
  "public": false,
  "redirect_uris": [],
  "grant_types": ["client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"],
  "scopes": ["api.read"],
  "require_pkce": false,
  "allowed_audiences": null,
  "token_exchange": { "allowed_audiences": ["inventory-api"], "allow_impersonation": false, "allow_delegation": true, "require_own_actor": true, "require_subject_audience": true }
}
```

### Trusted external issuers

To accept tokens from another IdP (Entra ID, Okta, Auth0, Keycloak, or
another instance of this server) as `subject_token`, `actor_token` or
`assertion`, add the issuer and its JWKS. See `config/examples/trusted_issuers.json`:

```json
[{ "issuer": "https://login.example-idp.com", "jwks": { "keys": [ { "kty": "RSA", "kid": "…", "n": "…", "e": "AQAB" } ] } }]
```

In Elixir config you can also use `jwks_path: "/path/to/jwks.json"`. Accepted
signing algorithms are `RS256/384/512`, `PS256` and `ES256/384`.

---

## Testing

```bash
mix test                      # full suite
```

```bash
mix test --cover              # with coverage (threshold 70%, currently ~90%)
```

```bash
mix test test/token_exchange/token_exchange_test.exs        # one file
```

```bash
mix test test/token_exchange/grants_test.exs:12             # one test by line
```

```bash
mix ci                        # format check + warnings-as-errors compile + tests (same as CI)
```

The tests call the Plug router directly with `Plug.Test`, so no port is
opened. `config/test.exs` sets `server: false`. The suite covers:

| File | Covers |
|---|---|
| `pkce_test.exs` | RFC 7636 Appendix B vector, plain, malformed and downgrade cases |
| `authorization_code_test.exs` | Full PKCE flow, code replay revoking tokens, client/redirect binding, consent denied, open-redirect protection |
| `grants_test.exs` | Client credentials, password, refresh rotation, reuse detection, scope narrowing |
| `device_code_test.exs` | Pending, approved, denied, `slow_down`, expiry, user-code normalisation |
| `token_exchange_test.exs` | Impersonation, delegation, actor chains, down-scoping, audience policy, `may_act`, external issuers |
| `jwt_bearer_test.exs` | On-Behalf-Of, audience binding, app-only rejection, RFC 7523 assertions |
| `introspection_test.exs` | Introspection, revocation (access and refresh family), userinfo |
| `discovery_test.exs` | Metadata, JWKS, CORS |
| `store_test.exs` | Expiry sweep, family revocation |
| `consent_test.exs` | Standing consent: request limits, the user's decision, use, onward exchange, revocation, restart |
| `spiffe_test.exs` | JWT-SVID client auth, trust-domain isolation, wildcards, SVIDs in token exchange, binding tokens to the client, bundle rotation |

To test against a running server, use `./scripts/demo.sh [base_url]`.

---

## Docker

```bash
docker build -t ms-token-exchange .
```

```bash
docker run --rm -p 4000:4000 -e ISSUER=http://localhost:4000 ms-token-exchange
```

To run with a persistent key and custom clients:

```bash
./scripts/gen_key.sh priv/keys/signing_key.pem
```

```bash
docker run --rm -p 4000:4000 \
  -e ISSUER=https://auth.example.com \
  -e SIGNING_KEY_PATH=/keys/signing_key.pem \
  -e CLIENTS_CONFIG_PATH=/config/clients.json \
  -v "$PWD/priv/keys:/keys:ro" -v "$PWD/config/examples:/config:ro" \
  ms-token-exchange
```

Or with Compose (edit `docker-compose.yml` to enable the volumes):

```bash
docker compose up --build
```

The image is a multi-stage `mix release` on `debian:bookworm-slim`. It runs as
a non-root user (uid 10001) and has a `HEALTHCHECK` on `/health`.

---

## CI/CD

The pipeline is in `.github/workflows/ci.yml` and runs on pushes to `main`
and `claude/**`, on pull requests, and on manual dispatch.

```
 ┌──────────────────────────┐     ┌───────────────────────────┐     ┌────────────────────────┐
 │ test (matrix)            │ ──► │ e2e                       │ ──► │ publish (main only)    │
 │ • Elixir 1.17 / OTP 26   │     │ • docker build (buildx,   │     │ • push image to GHCR   │
 │ • Elixir 1.18 / OTP 27   │     │   GHA layer cache)        │     │   ghcr.io/<owner>/<repo>│
 │ • format --check         │     │ • run container           │     │   tags: sha-xxxx,latest│
 │ • deps.unlock --check-   │     │ • scripts/demo.sh against │     └────────────────────────┘
 │   unused                 │     │   the live container      │
 │ • compile --warnings-as- │     │ • dump logs on failure    │
 │   errors                 │     └───────────────────────────┘
 │ • test --cover           │
 └──────────────────────────┘
```

| Job | What it guarantees |
|---|---|
| **test** | Code is formatted, compiles with no warnings on two Elixir/OTP versions, every test passes and coverage stays at or above 70%. Deps and `_build` are cached by `mix.lock` hash. |
| **python-client** | The Python client in `clients/python` passes lint and tests on two Python versions. |
| **e2e** | The production Docker image builds, boots and passes the full `demo.sh` flow over real HTTP. |
| **publish** | Runs only on pushes to `main`. Pushes `ghcr.io/<owner>/<repo>:latest` and `:sha-<short>` using the built-in `GITHUB_TOKEN` (no extra secrets needed). |

### Setting up the pipeline in your repository

1. Push the repository to GitHub. The workflow is picked up automatically.
2. Under **Settings → Actions → General → Workflow permissions**, allow *Read and write* (needed for GHCR publishing). Alternatively, rely on the job-level `packages: write` permission that the workflow already declares.
3. (Recommended) Under **Settings → Branches**, protect `main` and require the `Test (…)` and `End-to-end demo (Docker)` checks.
4. After the first publish, the package appears under **Packages**. Make it public or grant your deploy targets pull access.

### Running the CI steps locally

```bash
mix ci
```

```bash
docker build -t ms-token-exchange:ci . && docker run -d --name tx -p 4000:4000 ms-token-exchange:ci
```

```bash
./scripts/demo.sh http://localhost:4000 && docker rm -f tx
```

You can also run the whole workflow with [`act`](https://github.com/nektos/act):

```bash
act -j test
```

### Deploying

The image is stateless apart from the in-memory store. A minimal Kubernetes
deployment looks like this:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata: { name: token-exchange }
spec:
  replicas: 1                       # see "Extending" before scaling out
  selector: { matchLabels: { app: token-exchange } }
  template:
    metadata: { labels: { app: token-exchange } }
    spec:
      containers:
        - name: app
          image: ghcr.io/<owner>/<repo>:latest
          ports: [{ containerPort: 4000 }]
          env:
            - { name: ISSUER, value: "https://auth.example.com" }
            - { name: SIGNING_KEY_PATH, value: /keys/signing_key.pem }
            - { name: CLIENTS_CONFIG_PATH, value: /config/clients.json }
          volumeMounts:
            - { name: keys, mountPath: /keys, readOnly: true }
            - { name: config, mountPath: /config, readOnly: true }
          readinessProbe: { httpGet: { path: /health, port: 4000 } }
          livenessProbe:  { httpGet: { path: /health, port: 4000 } }
      volumes:
        - { name: keys, secret: { secretName: token-exchange-signing-key } }
        - { name: config, secret: { secretName: token-exchange-clients } }
```

Terminate TLS at your ingress or load balancer, and set `ISSUER` to the
public `https://` URL.

---

## Production checklist

- [ ] Set `SIGNING_KEY_PATH` to a key held in a secret store. Never rely on the ephemeral key.
- [ ] Set `ISSUER` to the public HTTPS URL, and serve only over TLS.
- [ ] Replace the demo clients (`CLIENTS_CONFIG_PATH`) and use long random secrets.
- [ ] Set `CONSENT_STORE_PATH` to a file on a persistent, private volume if you use standing consent.
- [ ] Turn on `require_own_actor` and `require_subject_audience` for clients that use token exchange.
- [ ] Replace `TokenExchange.Users` with your real identity store (see below).
- [ ] Set `pkce_methods: ["S256"]` and remove the `password` grant unless you need it.
- [ ] Restrict `cors_origins` to your SPA origins.
- [ ] Use a shared store before running more than one replica.
- [ ] Rotate the signing key periodically. Publish old and new keys in the JWKS while the old tokens are still valid.
- [ ] Add rate limiting (for example at the ingress) on `/oauth2/token`, `/oauth2/authorize` and `/device`.

---

## Extending

| Want to… | Change |
|---|---|
| **Add a grant type** | Create `lib/token_exchange/grants/my_grant.ex` implementing `TokenExchange.Grants.Grant`, then add it to `@handlers` in `lib/token_exchange/grants.ex`. It's advertised in discovery automatically. |
| **Use a real user store** | Re-implement `TokenExchange.Users.authenticate/2`, `get/1` and `claims/2` against your database, LDAP or upstream IdP. |
| **Scale horizontally** | Back `TokenExchange.Store` with Postgres, Redis or Mnesia, keeping the same function signatures. |
| **Store clients in a DB** | Re-implement `TokenExchange.Clients.get/1` and `all/0`. |
| **Customise token claims** | `TokenExchange.Tokens.issue_access_token/1` accepts `:extra` claims. Grants pass extras through there. |
| **Change the login UI** | Edit `lib/token_exchange/web/html.ex`, or redirect to an external login app from `Web.Authorize`. |

---

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `could not compile dependency :jose` | OTP is older than 26. Upgrade Erlang/OTP. |
| `invalid_grant: code_verifier does not match` | The verifier must be the exact string the challenge was derived from: S256 is `base64url(sha256(verifier))` with no padding. |
| `invalid_client` with a public client | Public clients must send only `client_id`, with no secret and no Basic auth password. |
| `unauthorized_client` | The client's `grant_types` doesn't include the grant you used, or the token-exchange policy forbids impersonation or delegation. |
| `invalid_target` | The requested `audience` isn't in the client's allowed audiences. |
| OBO: `token audience does not include …` | Request the user token with `audience=<middle-tier client_id>`. |
| Tokens stop verifying after restart | You're using the ephemeral key. Set `SIGNING_KEY_PATH`. |
| `actor_token does not belong to the authenticated client` | The client has `require_own_actor`. Send its own JWT-SVID or `client_credentials` token as the actor. |
| `subject_token was not issued for this client` | The client has `require_subject_audience`. Request the subject token with `audience` set to this `client_id`. |
| `no trust bundle for SPIFFE trust domain …` | The trust domain isn't configured, or its bundle hasn't loaded yet. Look for `could not load SPIFFE bundle` in the logs. |
| `JWT-SVID audience must be exactly …` | Request the SVID with `-audience` set to this server's `ISSUER`, and no other audience. |
| `slow_down` during device polling | The device is polling faster than `interval`. Wait the returned interval, which grows by 5 s. |

---

## License

[MIT](LICENSE)
