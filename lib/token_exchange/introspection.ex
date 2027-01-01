defmodule TokenExchange.Introspection do
  @moduledoc """
  Token introspection (RFC 7662) and revocation (RFC 7009).

  Both endpoints require client authentication. Refresh tokens can only be
  introspected/revoked by the client they were issued to.
  """

  alias TokenExchange.{Config, Store, Tokens}

  @spec introspect(String.t() | nil, String.t() | nil, map()) :: map()
  def introspect(token, hint, client) when is_binary(token) do
    order = if hint == "refresh_token", do: [:refresh, :access], else: [:access, :refresh]

    Enum.find_value(order, %{"active" => false}, fn
      :access -> introspect_access(token)
      :refresh -> introspect_refresh(token, client)
    end)
  end

  def introspect(_, _, _), do: %{"active" => false}

  defp introspect_access(token) do
    case Tokens.verify_jwt(token, allow_external: false) do
      {:ok, claims} ->
        claims
        |> Map.take(~w(scope client_id sub aud iss exp iat nbf jti act consent_id))
        |> Map.merge(%{"active" => true, "token_type" => "Bearer"})

      {:error, _} ->
        nil
    end
  end

  defp introspect_refresh(token, client) do
    case Store.get_refresh(token) do
      {:ok, %{used: false, client_id: cid} = r} when cid == client.client_id ->
        %{
          "active" => true,
          "token_type" => "refresh_token",
          "scope" => Enum.join(r.scopes, " "),
          "client_id" => r.client_id,
          "sub" => r.sub,
          "iss" => Config.issuer(),
          "exp" => r.expires_at,
          "iat" => r.issued_at
        }

      _ ->
        nil
    end
  end

  @doc """
  Revokes a token. Per RFC 7009 §2.2 the response is identical whether or
  not the token was valid. Revoking a refresh token revokes its whole family.
  """
  @spec revoke(String.t() | nil, map()) :: :ok
  def revoke(token, client) when is_binary(token) do
    case Store.get_refresh(token) do
      {:ok, %{client_id: cid, family_id: family}} when cid == client.client_id ->
        Store.revoke_family(family)

      _ ->
        case Tokens.verify_jwt(token, allow_external: false) do
          {:ok, %{"jti" => jti, "exp" => exp, "client_id" => cid}} when cid == client.client_id ->
            Store.revoke_jti(jti, exp)

          _ ->
            :ok
        end
    end

    :ok
  end

  def revoke(_, _), do: :ok
end
