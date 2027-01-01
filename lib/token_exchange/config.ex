defmodule TokenExchange.Config do
  @moduledoc "Thin accessor over the `:token_exchange` application environment."

  @app :token_exchange

  @spec get(atom(), term()) :: term()
  def get(key, default \\ nil), do: Application.get_env(@app, key, default)

  def issuer, do: get(:issuer) |> String.trim_trailing("/")
  def access_token_ttl, do: get(:access_token_ttl, 900)
  def id_token_ttl, do: get(:id_token_ttl, 900)
  def refresh_token_ttl, do: get(:refresh_token_ttl, 2_592_000)
  def authorization_code_ttl, do: get(:authorization_code_ttl, 60)
  def device_code_ttl, do: get(:device_code_ttl, 600)
  def device_poll_interval, do: get(:device_poll_interval, 5)
  def pkce_methods, do: get(:pkce_methods, ["S256"])
  def trusted_issuers, do: get(:trusted_issuers, [])
  def consent_store_path, do: get(:consent_store_path)
  def spiffe_trust_domains, do: get(:spiffe_trust_domains, [])

  def endpoint(path), do: issuer() <> path
end
