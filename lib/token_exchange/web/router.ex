defmodule TokenExchange.Web.Router do
  @moduledoc """
  HTTP routes.

  | Method | Path                                      | Purpose                         |
  |--------|-------------------------------------------|---------------------------------|
  | GET    | /health                                   | liveness probe                  |
  | GET    | /.well-known/openid-configuration         | OIDC discovery                  |
  | GET    | /.well-known/oauth-authorization-server   | RFC 8414 metadata               |
  | GET    | /.well-known/jwks.json                    | signing keys                    |
  | GET    | /oauth2/authorize                         | login + consent page            |
  | POST   | /oauth2/authorize                         | submit login / consent          |
  | POST   | /oauth2/token                             | all grant types                 |
  | POST   | /oauth2/device_authorization              | RFC 8628 device request         |
  | GET    | /device                                   | device verification page        |
  | POST   | /device                                   | approve / deny a device         |
  | POST   | /oauth2/introspect                        | RFC 7662                        |
  | POST   | /oauth2/revoke                            | RFC 7009                        |
  | POST   | /oauth2/consent_request                   | agent asks for standing consent |
  | GET    | /consent/:id                              | answer one consent request      |
  | POST   | /consent/:id                              | approve / deny it               |
  | GET    | /consents                                 | sign in to see active consents  |
  | POST   | /consents                                 | list / revoke consents          |
  | GET    | /userinfo                                 | OIDC userinfo                   |
  """

  use Plug.Router
  use Plug.ErrorHandler

  require Logger

  alias TokenExchange.{
    ClientAuth,
    Consents,
    Device,
    Discovery,
    Grants,
    Introspection,
    Keys,
    OAuthError,
    Tokens,
    Users
  }

  alias TokenExchange.Web.{Authorize, Consent, HTML}

  plug(Plug.RequestId)
  plug(Plug.Logger)
  plug(:cors)
  plug(:match)

  plug(Plug.Parsers,
    parsers: [:urlencoded, :json],
    pass: ["*/*"],
    json_decoder: Jason
  )

  plug(:dispatch)

  # -- metadata --------------------------------------------------------------

  get("/health", do: json(conn, 200, %{status: "ok"}))

  get("/.well-known/openid-configuration", do: json(conn, 200, Discovery.metadata()))
  get("/.well-known/oauth-authorization-server", do: json(conn, 200, Discovery.metadata()))
  get("/.well-known/jwks.json", do: json(conn, 200, Keys.jwks()))

  # -- authorization code + PKCE ---------------------------------------------

  get("/oauth2/authorize", do: Authorize.show(conn))
  post("/oauth2/authorize", do: Authorize.submit(conn))

  # -- token endpoint --------------------------------------------------------

  post "/oauth2/token" do
    with {:ok, client} <- ClientAuth.authenticate(conn, conn.body_params),
         {:ok, response} <- Grants.handle(conn.body_params, client) do
      token_json(conn, 200, response)
    else
      {:error, %OAuthError{} = e} -> oauth_error(conn, e)
    end
  end

  # -- device flow -----------------------------------------------------------

  post "/oauth2/device_authorization" do
    with {:ok, client} <- ClientAuth.authenticate(conn, conn.body_params),
         {:ok, response} <- Device.authorize(conn.body_params, client) do
      token_json(conn, 200, response)
    else
      {:error, %OAuthError{} = e} -> oauth_error(conn, e)
    end
  end

  get "/device" do
    html(conn, 200, HTML.device_form(conn.params["user_code"], nil))
  end

  post "/device" do
    p = conn.body_params
    decision = if p["action"] == "deny", do: :deny, else: :approve

    case Users.authenticate(p["username"], p["password"]) do
      {:ok, user} ->
        case Device.decide(p["user_code"], user, decision) do
          :ok ->
            msg =
              if decision == :approve,
                do: "Device connected. You can return to it now.",
                else: "Request denied."

            html(conn, 200, HTML.device_form(nil, nil, msg))

          {:error, reason} ->
            html(conn, 400, HTML.device_form(p["user_code"], reason))
        end

      :error ->
        html(conn, 401, HTML.device_form(p["user_code"], "Invalid username or password"))
    end
  end

  # -- standing consent ------------------------------------------------------

  post "/oauth2/consent_request" do
    with {:ok, client} <- ClientAuth.authenticate(conn, conn.body_params),
         {:ok, response} <- Consents.request(conn.body_params, client) do
      token_json(conn, 200, response)
    else
      {:error, %OAuthError{} = e} -> oauth_error(conn, e)
    end
  end

  get("/consent/:id", do: Consent.show(conn, id))
  post("/consent/:id", do: Consent.submit(conn, id))
  get("/consents", do: Consent.index(conn))
  post("/consents", do: Consent.manage(conn))

  # -- introspection / revocation --------------------------------------------

  post "/oauth2/introspect" do
    case ClientAuth.authenticate(conn, conn.body_params) do
      {:ok, client} ->
        p = conn.body_params
        token_json(conn, 200, Introspection.introspect(p["token"], p["token_type_hint"], client))

      {:error, e} ->
        oauth_error(conn, e)
    end
  end

  post "/oauth2/revoke" do
    case ClientAuth.authenticate(conn, conn.body_params) do
      {:ok, client} ->
        :ok = Introspection.revoke(conn.body_params["token"], client)
        send_resp(conn, 200, "")

      {:error, e} ->
        oauth_error(conn, e)
    end
  end

  # -- userinfo --------------------------------------------------------------

  match "/userinfo", via: [:get, :post] do
    with ["Bearer " <> token] <- get_req_header(conn, "authorization"),
         {:ok, claims} <- Tokens.verify_jwt(token, allow_external: false),
         true <- "openid" in TokenExchange.Scope.parse(claims["scope"]),
         {:ok, user} <- Users.get(claims["sub"]) do
      json(conn, 200, Users.claims(user, TokenExchange.Scope.parse(claims["scope"])))
    else
      _ ->
        conn
        |> put_resp_header("www-authenticate", ~s(Bearer error="invalid_token"))
        |> json(401, %{error: "invalid_token"})
    end
  end

  match _ do
    json(conn, 404, %{error: "not_found"})
  end

  # -- helpers ---------------------------------------------------------------

  @impl Plug.ErrorHandler
  def handle_errors(conn, %{kind: kind, reason: reason}) do
    status = conn.status || 500

    if status >= 500, do: Logger.error("request failed: #{inspect(kind)} #{inspect(reason)}")

    error = if status >= 500, do: "server_error", else: "invalid_request"
    json(conn, status, %{error: error})
  end

  defp json(conn, status, body) do
    conn
    |> put_resp_content_type("application/json")
    |> send_resp(status, Jason.encode!(body))
  end

  # RFC 6749 §5.1: token responses must not be cached.
  defp token_json(conn, status, body) do
    conn
    |> put_resp_header("cache-control", "no-store")
    |> put_resp_header("pragma", "no-cache")
    |> json(status, body)
  end

  defp html(conn, status, body) do
    conn
    |> put_resp_content_type("text/html")
    |> put_resp_header("x-frame-options", "DENY")
    |> send_resp(status, body)
  end

  defp oauth_error(conn, %OAuthError{status: 401} = e) do
    conn
    |> put_resp_header("www-authenticate", ~s(Basic realm="token-exchange"))
    |> token_json(401, OAuthError.to_map(e))
  end

  defp oauth_error(conn, %OAuthError{} = e), do: token_json(conn, e.status, OAuthError.to_map(e))

  # Minimal CORS so browser-based (SPA) clients can call the JSON endpoints.
  defp cors(conn, _opts) do
    allowed = TokenExchange.Config.get(:cors_origins, ["*"])

    case get_req_header(conn, "origin") do
      [origin] ->
        if "*" in allowed or origin in allowed do
          conn =
            conn
            |> put_resp_header("access-control-allow-origin", origin)
            |> put_resp_header("vary", "origin")
            |> put_resp_header("access-control-allow-headers", "authorization, content-type")
            |> put_resp_header("access-control-allow-methods", "GET, POST, OPTIONS")

          if conn.method == "OPTIONS", do: conn |> send_resp(204, "") |> halt(), else: conn
        else
          conn
        end

      _ ->
        conn
    end
  end
end
