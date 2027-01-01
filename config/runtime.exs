import Config

# Runtime configuration read from the environment (used by `mix run`,
# releases and Docker). Every variable is optional.
if port = System.get_env("PORT") do
  config :token_exchange, port: String.to_integer(port)
end

if issuer = System.get_env("ISSUER") do
  config :token_exchange, issuer: issuer
end

if key_path = System.get_env("SIGNING_KEY_PATH") do
  config :token_exchange, signing_key_path: key_path
end

for {env, key} <- [
      {"ACCESS_TOKEN_TTL", :access_token_ttl},
      {"REFRESH_TOKEN_TTL", :refresh_token_ttl},
      {"AUTHORIZATION_CODE_TTL", :authorization_code_ttl},
      {"DEVICE_CODE_TTL", :device_code_ttl}
    ] do
  if value = System.get_env(env) do
    config :token_exchange, [{key, String.to_integer(value)}]
  end
end

# File that keeps standing consents across restarts.
if consent_path = System.get_env("CONSENT_STORE_PATH") do
  config :token_exchange, consent_store_path: consent_path
end

# Optional JSON file that replaces the demo clients, e.g. mounted as a secret.
if clients_path = System.get_env("CLIENTS_CONFIG_PATH") do
  clients =
    clients_path
    |> File.read!()
    |> Jason.decode!(keys: :atoms)

  config :token_exchange, :clients, clients
end

# Optional JSON file with trusted external issuers for token exchange / OBO.
if trusted_path = System.get_env("TRUSTED_ISSUERS_PATH") do
  trusted =
    trusted_path
    |> File.read!()
    |> Jason.decode!()
    |> Enum.map(fn entry -> %{issuer: entry["issuer"], jwks: entry["jwks"]} end)

  config :token_exchange, trusted_issuers: trusted
end

# Optional JSON file with SPIFFE trust domains whose JWT-SVIDs are accepted.
if spiffe_path = System.get_env("SPIFFE_TRUST_DOMAINS_PATH") do
  config :token_exchange,
    spiffe_trust_domains: spiffe_path |> File.read!() |> Jason.decode!()
end
