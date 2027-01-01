defmodule TokenExchange.ConnCase do
  @moduledoc "Helpers for exercising the router with Plug.Test."

  use ExUnit.CaseTemplate

  using do
    quote do
      import Plug.Test
      import Plug.Conn
      import TokenExchange.ConnCase
    end
  end

  setup do
    TokenExchange.Store.reset!()
    TokenExchange.Consents.reset!()
    :ok
  end

  @router_opts TokenExchange.Web.Router.init([])

  def call(conn), do: TokenExchange.Web.Router.call(conn, @router_opts)

  def get_path(path, headers \\ []) do
    Plug.Test.conn(:get, path) |> put_headers(headers) |> call()
  end

  def post_form(path, params, headers \\ []) do
    Plug.Test.conn(:post, path, URI.encode_query(params))
    |> Plug.Conn.put_req_header("content-type", "application/x-www-form-urlencoded")
    |> put_headers(headers)
    |> call()
  end

  @doc "POST to the token endpoint, returns {status, decoded_json}."
  def token(params, headers \\ []) do
    conn = post_form("/oauth2/token", params, headers)
    {conn.status, Jason.decode!(conn.resp_body)}
  end

  def basic(id, secret), do: [{"authorization", "Basic " <> Base.encode64("#{id}:#{secret}")}]

  def claims(jwt) do
    %JOSE.JWT{fields: fields} = JOSE.JWT.peek_payload(jwt)
    fields
  end

  @doc "Password grant shortcut returning a user access token."
  def user_token(opts \\ []) do
    params =
      %{
        "grant_type" => "password",
        "username" => Keyword.get(opts, :username, "alice"),
        "password" => "password123",
        "scope" => Keyword.get(opts, :scope, "openid profile api.read")
      }
      |> then(fn p -> if aud = opts[:audience], do: Map.put(p, "audience", aud), else: p end)

    {200, body} = token(params, basic("legacy-client", "legacy-secret"))
    body
  end

  def service_token(params \\ %{}) do
    {200, body} =
      token(
        Map.merge(%{"grant_type" => "client_credentials"}, params),
        basic("service-client", "service-secret")
      )

    body["access_token"]
  end

  defp put_headers(conn, headers),
    do: Enum.reduce(headers, conn, fn {k, v}, c -> Plug.Conn.put_req_header(c, k, v) end)

  @doc "Signs a JWT with an arbitrary key (simulates an external IdP)."
  def sign_external(jwk, claims) do
    {_, token} =
      JOSE.JWT.sign(jwk, %{"alg" => "RS256", "kid" => "ext-1"}, claims) |> JOSE.JWS.compact()

    token
  end

  def now, do: System.system_time(:second)
end
