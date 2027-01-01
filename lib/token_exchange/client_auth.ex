defmodule TokenExchange.ClientAuth do
  @moduledoc """
  Client authentication for the token, introspection, revocation and device
  authorization endpoints (RFC 6749 §2.3).

  Supported methods:

    * `client_secret_basic` – `Authorization: Basic base64(client_id:client_secret)`
    * `client_secret_post`  – `client_id` + `client_secret` form parameters
    * `spiffe_jwt`          – a SPIFFE JWT-SVID as `client_assertion`
      (draft-ietf-oauth-spiffe-client-auth)
    * `none`                – public clients send only `client_id`
  """

  alias TokenExchange.{Clients, Crypto, OAuthError, Spiffe}

  @jwt_spiffe "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe"

  @spec authenticate(Plug.Conn.t(), map()) :: {:ok, map()} | {:error, OAuthError.t()}
  def authenticate(conn, params)

  def authenticate(conn, %{"client_assertion_type" => type} = params),
    do: assertion(conn, type, params)

  def authenticate(conn, %{"client_assertion" => _} = params), do: assertion(conn, nil, params)

  def authenticate(conn, params) do
    with {:ok, client_id, secret} <- extract(conn, params),
         {:ok, client} <- fetch(client_id) do
      verify(client, secret)
    end
  end

  # -- spiffe_jwt ------------------------------------------------------------

  defp assertion(conn, @jwt_spiffe, params) do
    with :ok <- only_method(conn, params),
         {:ok, svid} <- verify_svid(params["client_assertion"]),
         # Without a client_id, the SPIFFE ID itself is the client identifier.
         {:ok, client} <- fetch(params["client_id"] || svid["sub"]) do
      # The exact workload is kept, because a wildcard spiffe_id covers several.
      if client.spiffe_id && Spiffe.ID.matches?(client.spiffe_id, svid["sub"]),
        do: {:ok, Map.put(client, :authenticated_spiffe_id, svid["sub"])},
        else: {:error, OAuthError.invalid_client("SPIFFE ID is not authorized for this client")}
    end
  end

  defp assertion(_conn, _type, _params),
    do: {:error, OAuthError.invalid_client("client_assertion_type must be #{@jwt_spiffe}")}

  defp verify_svid(assertion) do
    case Spiffe.JwtSvid.verify(assertion) do
      {:ok, claims} ->
        {:ok, claims}

      {:error, reason} ->
        {:error, OAuthError.invalid_client("client_assertion is invalid: #{reason}")}
    end
  end

  # RFC 6749 §2.3: one authentication method per request.
  defp only_method(conn, params) do
    if Plug.Conn.get_req_header(conn, "authorization") == [] and is_nil(params["client_secret"]),
      do: :ok,
      else: {:error, OAuthError.invalid_request("use only one client authentication method")}
  end

  # -- client_secret_basic / client_secret_post / none -----------------------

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
