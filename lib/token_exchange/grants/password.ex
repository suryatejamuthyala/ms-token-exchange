defmodule TokenExchange.Grants.Password do
  @moduledoc """
  Resource Owner Password Credentials grant (RFC 6749 §4.3).

  **Deprecated** by the OAuth 2.0 Security BCP and removed in OAuth 2.1. Kept
  for migrating legacy first-party clients; enable it per client only.
  """

  @behaviour TokenExchange.Grants.Grant

  alias TokenExchange.{Grants, OAuthError, Scope, Tokens, Users}

  @impl true
  def grant_type, do: "password"

  @impl true
  def handle(params, client) do
    with {:ok, user} <- authenticate(params["username"], params["password"]),
         {:ok, scopes} <- Scope.resolve(params["scope"], client.scopes, []),
         {:ok, aud} <- Grants.resolve_audience(params, client, client.client_id) do
      attrs = %{sub: user.sub, client_id: client.client_id, scopes: scopes, aud: aud}
      refresh = "refresh_token" in client.grant_types and "offline_access" in scopes
      {:ok, Tokens.token_response(attrs, refresh: refresh, user: user)}
    end
  end

  defp authenticate(username, password) when is_binary(username) and is_binary(password) do
    case Users.authenticate(username, password) do
      {:ok, user} -> {:ok, user}
      :error -> {:error, OAuthError.invalid_grant("invalid username or password")}
    end
  end

  defp authenticate(_, _),
    do: {:error, OAuthError.invalid_request("username and password are required")}
end
