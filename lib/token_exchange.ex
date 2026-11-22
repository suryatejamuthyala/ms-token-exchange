defmodule TokenExchange do
  @moduledoc """
  An OAuth 2.0 / OpenID Connect authorization server focused on token
  issuance and token exchange.

  Supported grant types (see `TokenExchange.Grants`):

    * `authorization_code` with PKCE (RFC 6749 §4.1, RFC 7636)
    * `client_credentials` (RFC 6749 §4.4)
    * `refresh_token` with rotation + reuse detection (RFC 6749 §6, OAuth 2.1)
    * `password` – resource owner password credentials (RFC 6749 §4.3, legacy)
    * `urn:ietf:params:oauth:grant-type:device_code` (RFC 8628)
    * `urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693)
    * `urn:ietf:params:oauth:grant-type:jwt-bearer` (RFC 7523), including the
      Microsoft Entra ID style *On-Behalf-Of* flow (`requested_token_use=on_behalf_of`)

  Supporting endpoints: discovery (RFC 8414 / OIDC), JWKS, introspection
  (RFC 7662), revocation (RFC 7009), userinfo and device authorization.
  """
end
