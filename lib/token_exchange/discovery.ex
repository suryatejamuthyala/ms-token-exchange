defmodule TokenExchange.Discovery do
  @moduledoc "Authorization Server Metadata (RFC 8414) / OIDC Discovery 1.0."

  alias TokenExchange.{Config, Grants}

  def metadata do
    e = &Config.endpoint/1

    %{
      "issuer" => Config.issuer(),
      "authorization_endpoint" => e.("/oauth2/authorize"),
      "token_endpoint" => e.("/oauth2/token"),
      "device_authorization_endpoint" => e.("/oauth2/device_authorization"),
      "introspection_endpoint" => e.("/oauth2/introspect"),
      "revocation_endpoint" => e.("/oauth2/revoke"),
      "userinfo_endpoint" => e.("/userinfo"),
      "jwks_uri" => e.("/.well-known/jwks.json"),
      "response_types_supported" => ["code"],
      "response_modes_supported" => ["query"],
      "grant_types_supported" => Grants.supported(),
      "subject_types_supported" => ["public"],
      "id_token_signing_alg_values_supported" => ["RS256"],
      "token_endpoint_auth_methods_supported" => confidential_auth_methods() ++ ["none"],
      "introspection_endpoint_auth_methods_supported" => confidential_auth_methods(),
      "revocation_endpoint_auth_methods_supported" => confidential_auth_methods(),
      "code_challenge_methods_supported" => Config.pkce_methods(),
      "scopes_supported" => scopes_supported(),
      "claims_supported" =>
        ~w(sub iss aud exp iat auth_time nonce name preferred_username email email_verified act),
      "authorization_response_iss_parameter_supported" => true
    }
  end

  defp confidential_auth_methods do
    spiffe = if Config.spiffe_trust_domains() == [], do: [], else: ["spiffe_jwt"]
    ["client_secret_basic", "client_secret_post"] ++ spiffe
  end

  defp scopes_supported do
    TokenExchange.Clients.all() |> Enum.flat_map(& &1.scopes) |> Enum.uniq() |> Enum.sort()
  end
end
