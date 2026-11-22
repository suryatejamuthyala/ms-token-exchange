defmodule TokenExchange.Grants.RefreshToken do
  @moduledoc """
  `refresh_token` grant (RFC 6749 §6) with refresh-token rotation and reuse
  detection (OAuth 2.0 Security BCP §4.14).

  Every successful refresh invalidates the presented token and issues a new
  one in the same family. Presenting an already-rotated token revokes the
  entire family, cutting off an attacker holding a stolen token.

  The client may request a narrower scope but never a broader one.
  """

  @behaviour TokenExchange.Grants.Grant

  alias TokenExchange.{OAuthError, Scope, Store, Tokens, Users}

  @impl true
  def grant_type, do: "refresh_token"

  @impl true
  def handle(params, client) do
    token = params["refresh_token"]

    with {:ok, record} <- fetch(token),
         :ok <- check_client(record, client),
         :ok <- check_reuse(record),
         {:ok, scopes} <- Scope.resolve(params["scope"], record.scopes, record.scopes) do
      Store.update_refresh(token, %{record | used: true})

      user =
        case Users.get(record.sub) do
          {:ok, user} -> user
          :error -> nil
        end

      attrs = %{
        sub: record.sub,
        client_id: client.client_id,
        scopes: scopes,
        aud: record.aud,
        act: record.act
      }

      {:ok,
       Tokens.token_response(attrs,
         refresh: record.family_id,
         user: user,
         auth_time: record.auth_time
       )}
    end
  end

  defp fetch(nil), do: {:error, OAuthError.invalid_request("refresh_token is required")}

  defp fetch(token) do
    case Store.get_refresh(token) do
      {:ok, record} -> {:ok, record}
      {:error, _} -> {:error, OAuthError.invalid_grant("invalid or expired refresh token")}
    end
  end

  defp check_client(%{client_id: id}, %{client_id: id}), do: :ok

  defp check_client(_, _),
    do: {:error, OAuthError.invalid_grant("refresh token was issued to another client")}

  defp check_reuse(%{used: false}), do: :ok

  defp check_reuse(%{used: true, family_id: family_id}) do
    Store.revoke_family(family_id)
    {:error, OAuthError.invalid_grant("refresh token reuse detected; token family revoked")}
  end
end
