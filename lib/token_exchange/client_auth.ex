defmodule TokenExchange.ClientAuth do
  @moduledoc """
  Client authentication for the token, introspection, revocation and device
  authorization endpoints (RFC 6749 §2.3).

  Supported methods:

    * `client_secret_basic` – `Authorization: Basic base64(client_id:client_secret)`
    * `client_secret_post`  – `client_id` + `client_secret` form parameters
    * `none`                – public clients send only `client_id`
  """

  alias TokenExchange.{Clients, Crypto, OAuthError}

  @spec authenticate(Plug.Conn.t(), map()) :: {:ok, map()} | {:error, OAuthError.t()}
  def authenticate(conn, params) do
    with {:ok, client_id, secret} <- extract(conn, params),
         {:ok, client} <- fetch(client_id) do
      verify(client, secret)
    end
  end

  defp extract(conn, params) do
    case Plug.Conn.get_req_header(conn, "authorization") do
      ["Basic " <> encoded | _] ->
        with {:ok, decoded} <- Base.decode64(encoded),
             [id, secret] <- String.split(decoded, ":", parts: 2) do
          # RFC 6749 §2.3.1: credentials are form-urlencoded before base64.
          {:ok, URI.decode_www_form(id), URI.decode_www_form(secret)}
        else
          _ -> {:error, OAuthError.invalid_client("malformed Basic authorization header")}
        end

      _ ->
        case params["client_id"] do
          id when is_binary(id) and id != "" -> {:ok, id, params["client_secret"]}
          _ -> {:error, OAuthError.invalid_client("client_id is required")}
        end
    end
  end

  defp fetch(client_id) do
    case Clients.get(client_id) do
      {:ok, client} -> {:ok, client}
      :error -> {:error, OAuthError.invalid_client("unknown client")}
    end
  end

  defp verify(%{public: true} = client, secret) when secret in [nil, ""], do: {:ok, client}

  defp verify(%{public: true}, _secret),
    do: {:error, OAuthError.invalid_client("public clients must not send a client_secret")}

  defp verify(client, secret) do
    if Crypto.secure_compare(secret, client.client_secret),
      do: {:ok, client},
      else: {:error, OAuthError.invalid_client()}
  end
end
