defmodule TokenExchange.Grants.AuthorizationCode do
  @moduledoc """
  `authorization_code` grant with PKCE (RFC 6749 §4.1.3, RFC 7636 §4.5).

  Codes are single use. Replaying a code revokes the refresh-token family
  that was issued from it (RFC 6749 §4.1.2, OAuth 2.1 §4.1.3).
  """

  @behaviour TokenExchange.Grants.Grant

  alias TokenExchange.{OAuthError, PKCE, Store, Tokens, Users}

  @impl true
  def grant_type, do: "authorization_code"

  @impl true
  def handle(params, client) do
    code = params["code"]

    with :ok <- require_param(code, "code"),
         {:ok, record} <- fetch_code(code),
         :ok <- check_not_used(code, record),
         :ok <- check_client(record, client),
         :ok <- check_redirect_uri(record, params["redirect_uri"]),
         :ok <- check_pkce(record, params["code_verifier"]),
         {:ok, user} <- fetch_user(record.sub) do
      family_id = TokenExchange.Crypto.random_token(12)
      Store.update_code(code, %{record | used: true, family_id: family_id})

      attrs = %{
        sub: user.sub,
        client_id: client.client_id,
        scopes: record.scopes,
        aud: record.aud
      }

      refresh =
        if "refresh_token" in client.grant_types and "offline_access" in record.scopes,
          do: family_id,
          else: false

      {:ok,
       Tokens.token_response(attrs,
         refresh: refresh,
         user: user,
         nonce: record.nonce,
         auth_time: record.auth_time
       )}
    end
  end

  defp require_param(nil, name), do: {:error, OAuthError.invalid_request("#{name} is required")}
  defp require_param(_, _), do: :ok

  defp fetch_code(code) do
    case Store.get_code(code) do
      {:ok, record} -> {:ok, record}
      {:error, :expired} -> {:error, OAuthError.invalid_grant("authorization code expired")}
      {:error, :not_found} -> {:error, OAuthError.invalid_grant("invalid authorization code")}
    end
  end

  defp check_not_used(_code, %{used: false}), do: :ok

  defp check_not_used(_code, %{used: true, family_id: family_id}) do
    Store.revoke_family(family_id)
    {:error, OAuthError.invalid_grant("authorization code already used; issued tokens revoked")}
  end

  defp check_client(%{client_id: id}, %{client_id: id}), do: :ok

  defp check_client(_, _),
    do: {:error, OAuthError.invalid_grant("code was issued to another client")}

  defp check_redirect_uri(%{redirect_uri: uri}, uri), do: :ok
  defp check_redirect_uri(_, _), do: {:error, OAuthError.invalid_grant("redirect_uri mismatch")}

  defp check_pkce(record, verifier) do
    case PKCE.verify(record.code_challenge, verifier, record.code_challenge_method) do
      :ok -> :ok
      {:error, reason} -> {:error, OAuthError.invalid_grant(reason)}
    end
  end

  defp fetch_user(sub) do
    case Users.get(sub) do
      {:ok, user} -> {:ok, user}
      :error -> {:error, OAuthError.invalid_grant("user no longer exists")}
    end
  end
end
