defmodule TokenExchange.Web.Consent do
  @moduledoc """
  The user's pages for standing consents: `/consent/:id` to answer one request,
  and `/consents` to see and revoke what is active.

  There are no cookies. `/consents` keeps the user signed in for ten minutes with
  a random session token in the page's own forms, which other sites can't send.
  """

  import Plug.Conn

  alias TokenExchange.{Clients, Consents, Crypto, Store, Users}
  alias TokenExchange.Web.HTML

  @session_ttl 600

  def show(conn, id) do
    case Consents.get(id) do
      {:ok, %{status: :pending} = consent} -> render_request(conn, 200, consent, nil)
      _ -> gone(conn)
    end
  end

  def submit(conn, id) do
    p = conn.body_params

    with {:ok, %{status: :pending} = consent} <- Consents.get(id),
         {:auth, _, {:ok, user}} <-
           {:auth, consent, Users.authenticate(p["username"], p["password"])},
         decision when decision != nil <- decision(p["action"]),
         {:decide, _, :ok} <- {:decide, consent, Consents.decide(id, user, decision)} do
      html(conn, 200, HTML.consent_done(decision))
    else
      {:auth, consent, :error} ->
        render_request(conn, 401, consent, "Invalid username or password")

      {:decide, consent, {:error, reason}} ->
        render_request(conn, 403, consent, reason)

      _ ->
        gone(conn)
    end
  end

  def index(conn), do: html(conn, 200, HTML.consents_login(nil))

  def manage(conn) do
    p = conn.body_params

    case {p["session"], p["revoke"]} do
      {nil, _} ->
        case Users.authenticate(p["username"], p["password"]) do
          {:ok, user} ->
            session = Crypto.random_token(32)
            Store.put_session(session, %{sub: user.sub, expires_at: Store.now() + @session_ttl})
            render_list(conn, session, user.sub, nil)

          :error ->
            html(conn, 401, HTML.consents_login("Invalid username or password"))
        end

      {session, id} ->
        case Store.get_session(session) do
          {:ok, %{sub: sub}} ->
            message = if id && Consents.revoke(id, sub) == :ok, do: "Access removed."
            render_list(conn, session, sub, message)

          {:error, _} ->
            html(conn, 401, HTML.consents_login("Please sign in again."))
        end
    end
  end

  # Only an explicit choice counts.
  defp decision("approve"), do: :approve
  defp decision("deny"), do: :deny
  defp decision(_), do: nil

  defp render_request(conn, status, consent, error),
    do: html(conn, status, HTML.consent_request(consent, client(consent), error))

  defp render_list(conn, session, sub, message) do
    consents = for c <- Consents.list(sub), do: {c, client(c)}
    html(conn, 200, HTML.consents(consents, session, message))
  end

  defp client(%{client_id: id}) do
    case Clients.get(id) do
      {:ok, client} -> client
      :error -> %{client_id: id, scope_descriptions: %{}}
    end
  end

  defp gone(conn),
    do:
      html(
        conn,
        404,
        HTML.error_page("Request not found", "It has expired or was already answered.")
      )

  defp html(conn, status, body) do
    conn
    |> put_resp_content_type("text/html")
    |> put_resp_header("x-frame-options", "DENY")
    |> put_resp_header("cache-control", "no-store")
    |> put_resp_header("referrer-policy", "no-referrer")
    |> send_resp(status, body)
  end
end
