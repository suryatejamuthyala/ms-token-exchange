defmodule TokenExchange.Web.Authorize do
  @moduledoc """
  Authorization endpoint (RFC 6749 §3.1, §4.1.1) with PKCE (RFC 7636).

  `GET` validates the request and shows a combined login + consent page.
  `POST` authenticates the user, records the decision and redirects back to
  the client with `code`, `state` and `iss` (RFC 9207).

  Errors about the client or redirect URI are shown to the user (never
  redirected, to avoid open redirects); all other errors are returned to the
  client's redirect URI.
  """

  import Plug.Conn

  alias TokenExchange.{Clients, Config, Crypto, PKCE, Scope, Store, Users}
  alias TokenExchange.Web.HTML

  @passthrough ~w(response_type client_id redirect_uri scope state nonce code_challenge code_challenge_method audience)

  def show(conn) do
    case validate(conn.params) do
      {:ok, req} -> render_login(conn, req, nil)
      {:error, conn_fun} -> conn_fun.(conn)
    end
  end

  def submit(conn) do
    params = conn.params

    with {:ok, req} <- validate(params) do
      case params["action"] do
        "deny" ->
          redirect_error(conn, req, "access_denied", "the user denied the request")

        _ ->
          case Users.authenticate(params["username"], params["password"]) do
            {:ok, user} -> issue_code(conn, req, user)
            :error -> render_login(conn, req, "Invalid username or password", 401)
          end
      end
    else
      {:error, conn_fun} -> conn_fun.(conn)
    end
  end

  # ---------------------------------------------------------------------------

  defp validate(params) do
    with {:ok, client} <- fetch_client(params["client_id"]),
         {:ok, redirect_uri} <- fetch_redirect_uri(client, params["redirect_uri"]) do
      req = %{client: client, redirect_uri: redirect_uri, state: params["state"], params: params}

      with :ok <- check_response_type(params["response_type"]),
           :ok <- check_grant(client),
           {:ok, scopes} <-
             Scope.resolve(params["scope"], client.scopes, []) |> map_scope_error(),
           {:ok, challenge, method} <- check_pkce(client, params) do
        {:ok,
         Map.merge(req, %{
           scopes: scopes,
           code_challenge: challenge,
           code_challenge_method: method
         })}
      else
        {:redirect_error, error, desc} ->
          {:error, &redirect_error(&1, req, error, desc)}
      end
    end
  end

  defp fetch_client(client_id) do
    case Clients.get(client_id) do
      {:ok, client} ->
        {:ok, client}

      :error ->
        {:error, &render_error(&1, "Unknown client", "client_id is missing or not registered")}
    end
  end

  defp fetch_redirect_uri(%{redirect_uris: [only]}, nil), do: {:ok, only}

  defp fetch_redirect_uri(client, uri) do
    if Clients.redirect_uri_valid?(client, uri),
      do: {:ok, uri},
      else:
        {:error,
         &render_error(
           &1,
           "Invalid redirect URI",
           "redirect_uri is not registered for this client"
         )}
  end

  defp check_response_type("code"), do: :ok

  defp check_response_type(nil),
    do: {:redirect_error, "invalid_request", "response_type is required"}

  defp check_response_type(_),
    do: {:redirect_error, "unsupported_response_type", "only response_type=code is supported"}

  defp check_grant(client) do
    if Clients.grant_allowed?(client, "authorization_code"),
      do: :ok,
      else:
        {:redirect_error, "unauthorized_client", "client may not use the authorization code flow"}
  end

  defp map_scope_error({:ok, _} = ok), do: ok
  defp map_scope_error({:error, e}), do: {:redirect_error, e.error, e.description}

  defp check_pkce(client, params) do
    challenge = params["code_challenge"]

    cond do
      client.require_pkce and challenge in [nil, ""] ->
        {:redirect_error, "invalid_request", "code_challenge is required (PKCE)"}

      true ->
        case PKCE.validate_challenge(challenge, params["code_challenge_method"]) do
          {:ok, c, m} -> {:ok, c, m}
          {:error, reason} -> {:redirect_error, "invalid_request", reason}
        end
    end
  end

  defp issue_code(conn, req, user) do
    code = Crypto.random_token(32)
    now = Store.now()

    Store.put_code(code, %{
      client_id: req.client.client_id,
      redirect_uri: req.redirect_uri,
      sub: user.sub,
      scopes: req.scopes,
      aud: req.params["audience"],
      nonce: req.params["nonce"],
      code_challenge: req.code_challenge,
      code_challenge_method: req.code_challenge_method,
      auth_time: now,
      used: false,
      family_id: nil,
      expires_at: now + Config.authorization_code_ttl()
    })

    redirect(conn, req.redirect_uri, %{
      "code" => code,
      "state" => req.state,
      "iss" => Config.issuer()
    })
  end

  defp render_login(conn, req, error, status \\ 200) do
    hidden = Map.take(req.params, @passthrough) |> Map.put("redirect_uri", req.redirect_uri)

    conn
    |> put_resp_content_type("text/html")
    |> put_resp_header("x-frame-options", "DENY")
    |> put_resp_header("cache-control", "no-store")
    |> send_resp(status, HTML.login(req.client, req.scopes, hidden, error))
  end

  defp render_error(conn, title, desc) do
    conn
    |> put_resp_content_type("text/html")
    |> send_resp(400, HTML.error_page(title, desc))
  end

  defp redirect_error(conn, req, error, desc) do
    redirect(conn, req.redirect_uri, %{
      "error" => error,
      "error_description" => desc,
      "state" => req.state,
      "iss" => Config.issuer()
    })
  end

  defp redirect(conn, uri, params) do
    query = params |> Enum.reject(fn {_, v} -> is_nil(v) end) |> URI.encode_query()
    parsed = URI.parse(uri)
    merged = if parsed.query in [nil, ""], do: query, else: parsed.query <> "&" <> query
    location = URI.to_string(%{parsed | query: merged})

    conn
    |> put_resp_header("location", location)
    |> put_resp_header("cache-control", "no-store")
    |> send_resp(302, "")
  end
end
