import Config

# ---------------------------------------------------------------------------
# Core server settings
# ---------------------------------------------------------------------------
config :token_exchange,
  # Start the HTTP listener (disabled in tests, where Plug.Test is used).
  server: true,
  port: 4000,
  issuer: "http://localhost:4000",
  # Lifetimes (seconds)
  access_token_ttl: 900,
  id_token_ttl: 900,
  refresh_token_ttl: 60 * 60 * 24 * 30,
  authorization_code_ttl: 60,
  device_code_ttl: 600,
  device_poll_interval: 5,
  # PKCE policy
  pkce_methods: ["S256", "plain"],
  # Path to a PEM-encoded RSA private key. When nil an ephemeral 2048-bit key
  # is generated at boot (fine for local dev, NOT for production).
  signing_key_path: nil,
  # External issuers whose tokens are accepted as subject/actor tokens in
  # token exchange and as assertions in the JWT-bearer / on-behalf-of grants.
  # Each entry: %{issuer: "...", jwks: %{"keys" => [...]}} or %{issuer: "...", jwks_path: "..."}
  trusted_issuers: [],
  # SPIFFE trust domains whose workloads may authenticate with a JWT-SVID.
  # Each entry: %{trust_domain: "example.org", bundle_endpoint: "https://..."},
  # or bundle_path: "/path/to/bundle.json", or bundle: %{"keys" => [...]}
  spiffe_trust_domains: [],
  # File that keeps standing consents across restarts. When nil they are kept in
  # memory only (fine for local dev, NOT for production).
  consent_store_path: nil,
  # Origins allowed to call the JSON endpoints from a browser ("*" = any).
  cors_origins: ["*"]

# ---------------------------------------------------------------------------
# Demo clients. Override in runtime.exs / per-env config for real deployments.
# ---------------------------------------------------------------------------
config :token_exchange, :clients, [
  %{
    client_id: "spa-client",
    name: "Single Page App (public, PKCE)",
    public: true,
    redirect_uris: ["http://localhost:3000/callback", "http://127.0.0.1:3000/callback"],
    grant_types: ["authorization_code", "refresh_token"],
    scopes: ["openid", "profile", "email", "offline_access", "api.read", "api.write"],
    require_pkce: true
  },
  %{
    client_id: "web-client",
    client_secret: "web-secret",
    name: "Server-side Web App (confidential)",
    redirect_uris: ["http://localhost:3000/callback"],
    grant_types: ["authorization_code", "refresh_token"],
    scopes: ["openid", "profile", "email", "offline_access", "api.read", "api.write"],
    require_pkce: false
  },
  %{
    client_id: "service-client",
    client_secret: "service-secret",
    name: "Backend Service (machine-to-machine)",
    grant_types: [
      "client_credentials",
      "urn:ietf:params:oauth:grant-type:token-exchange",
      "urn:ietf:params:oauth:grant-type:jwt-bearer"
    ],
    scopes: ["api.read", "api.write", "downstream.read", "openid", "profile"],
    # Token-exchange policy
    token_exchange: %{
      allowed_audiences: ["downstream-api", "orders-api"],
      allow_impersonation: true,
      allow_delegation: true
    }
  },
  %{
    client_id: "cli-client",
    name: "CLI / TV device (public)",
    public: true,
    grant_types: ["urn:ietf:params:oauth:grant-type:device_code", "refresh_token"],
    scopes: ["openid", "profile", "offline_access", "api.read"]
  },
  %{
    client_id: "legacy-client",
    client_secret: "legacy-secret",
    name: "Legacy first-party app (ROPC)",
    grant_types: ["password", "refresh_token"],
    scopes: ["openid", "profile", "offline_access", "api.read"]
  }
]

# ---------------------------------------------------------------------------
# Demo users (passwords are hashed at boot; never ship real users like this).
# ---------------------------------------------------------------------------
config :token_exchange, :users, [
  %{
    sub: "user-alice",
    username: "alice",
    password: "password123",
    name: "Alice Example",
    email: "alice@example.com"
  },
  %{
    sub: "user-bob",
    username: "bob",
    password: "password123",
    name: "Bob Example",
    email: "bob@example.com"
  }
]

config :logger, :console, format: "$time $metadata[$level] $message\n", metadata: [:request_id]

import_config "#{config_env()}.exs"
