defmodule TokenExchange.Grants.ClientCredentials do
  @moduledoc """
  `client_credentials` grant (RFC 6749 §4.4) for machine-to-machine calls.
  The token subject is the client itself; no refresh token is issued.
  """

  @behaviour TokenExchange.Grants.Grant

  alias TokenExchange.{Grants, OAuthError, Scope, Tokens}

  @impl true
  def grant_type, do: "client_credentials"

  @impl true
  def handle(params, %{public: true}) when is_map(params),
    do: {:error, OAuthError.unauthorized_client("public clients cannot use client_credentials")}

  def handle(params, client) do
    # OIDC scopes make no sense without an end user.
    allowed = client.scopes -- ["openid", "offline_access"]

    with {:ok, scopes} <- Scope.resolve(params["scope"], allowed, allowed),
         {:ok, aud} <- Grants.resolve_audience(params, client, client.client_id) do
      {:ok,
       Tokens.token_response(%{
         sub: client.client_id,
         client_id: client.client_id,
         scopes: scopes,
         aud: aud
       })}
    end
  end
end
