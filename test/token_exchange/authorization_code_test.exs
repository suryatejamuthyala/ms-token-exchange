defmodule TokenExchange.AuthorizationCodeTest do
  use TokenExchange.ConnCase

  alias TokenExchange.PKCE

  @redirect "http://localhost:3000/callback"

  defp authorize_params(overrides \\ %{}) do
    Map.merge(
      %{
        "response_type" => "code",
        "client_id" => "spa-client",
        "redirect_uri" => @redirect,
        "scope" => "openid profile email offline_access api.read",
        "state" => "xyz",
        "nonce" => "n-0S6",
        "code_challenge_method" => "S256"
      },
      overrides
    )
  end

  defp login(params) do
    conn =
      post_form(
        "/oauth2/authorize",
        Map.merge(params, %{
          "username" => "alice",
          "password" => "password123",
          "action" => "approve"
        })
      )

    assert conn.status == 302
    [location] = get_resp_header(conn, "location")
    URI.parse(location)
  end

  defp code_from(uri), do: URI.decode_query(uri.query)

  defp get_code(verifier, overrides \\ %{}) do
    params =
      authorize_params(Map.put(overrides, "code_challenge", PKCE.challenge(verifier, "S256")))

    login(params) |> code_from() |> Map.fetch!("code")
  end

  defp redeem(code, verifier, client \\ "spa-client", headers \\ []) do
    token(
      %{
        "grant_type" => "authorization_code",
        "code" => code,
        "redirect_uri" => @redirect,
        "client_id" => client,
        "code_verifier" => verifier
      },
      headers
    )
  end

  test "GET /oauth2/authorize renders the login page" do
    verifier = PKCE.generate_verifier()

    query =
      authorize_params(%{"code_challenge" => PKCE.challenge(verifier, "S256")})
      |> URI.encode_query()

    conn = get_path("/oauth2/authorize?" <> query)

    assert conn.status == 200
    assert conn.resp_body =~ "Single Page App"
    assert conn.resp_body =~ "api.read"
  end

  test "full public-client flow with PKCE S256" do
    verifier = PKCE.generate_verifier()
    params = authorize_params(%{"code_challenge" => PKCE.challenge(verifier, "S256")})
    uri = login(params)
    query = code_from(uri)

    assert "#{uri.scheme}://#{uri.host}:#{uri.port}#{uri.path}" == @redirect
    assert query["state"] == "xyz"
    assert query["iss"] == "http://localhost:4000"

    {200, body} = redeem(query["code"], verifier)
    assert body["token_type"] == "Bearer"
    assert body["refresh_token"]

    at = claims(body["access_token"])
    assert at["sub"] == "user-alice"
    assert at["client_id"] == "spa-client"
    assert at["scope"] == "openid profile email offline_access api.read"

    id = claims(body["id_token"])
    assert id["aud"] == "spa-client"
    assert id["nonce"] == "n-0S6"
    assert id["email"] == "alice@example.com"
    assert id["at_hash"]
  end

  test "wrong code_verifier is rejected" do
    code = get_code(PKCE.generate_verifier())
    assert {400, %{"error" => "invalid_grant"}} = redeem(code, PKCE.generate_verifier())
  end

  test "missing code_verifier is rejected" do
    code = get_code(PKCE.generate_verifier())
    assert {400, %{"error" => "invalid_grant"}} = redeem(code, nil)
  end

  test "code replay is rejected and revokes the refresh token family" do
    verifier = PKCE.generate_verifier()
    code = get_code(verifier)
    {200, body} = redeem(code, verifier)

    assert {400, %{"error" => "invalid_grant"}} = redeem(code, verifier)

    assert {400, %{"error" => "invalid_grant"}} =
             token(%{
               "grant_type" => "refresh_token",
               "refresh_token" => body["refresh_token"],
               "client_id" => "spa-client"
             })
  end

  test "code bound to the client and redirect_uri" do
    verifier = PKCE.generate_verifier()
    code = get_code(verifier)

    assert {400, %{"error" => "invalid_grant"}} =
             redeem(code, verifier, "web-client", basic("web-client", "web-secret"))

    assert {400, %{"error" => "invalid_grant"}} =
             token(%{
               "grant_type" => "authorization_code",
               "code" => code,
               "redirect_uri" => "http://127.0.0.1:3000/callback",
               "client_id" => "spa-client",
               "code_verifier" => verifier
             })
  end

  test "public clients must use PKCE" do
    conn = get_path("/oauth2/authorize?" <> URI.encode_query(authorize_params()))
    assert conn.status == 302
    [loc] = get_resp_header(conn, "location")
    assert %{"error" => "invalid_request", "state" => "xyz"} = loc |> URI.parse() |> code_from()
  end

  test "confidential client without PKCE" do
    params =
      authorize_params(%{"client_id" => "web-client", "scope" => "openid"})
      |> Map.delete("code_challenge_method")

    code = login(params) |> code_from() |> Map.fetch!("code")

    assert {200, %{"id_token" => _} = body} =
             token(
               %{
                 "grant_type" => "authorization_code",
                 "code" => code,
                 "redirect_uri" => @redirect
               },
               basic("web-client", "web-secret")
             )

    refute Map.has_key?(body, "refresh_token")
  end

  test "unregistered redirect_uri is never redirected to" do
    conn =
      get_path(
        "/oauth2/authorize?" <>
          URI.encode_query(authorize_params(%{"redirect_uri" => "https://evil.example/cb"}))
      )

    assert conn.status == 400
    assert get_resp_header(conn, "location") == []
  end

  test "unknown client" do
    conn =
      get_path(
        "/oauth2/authorize?" <> URI.encode_query(authorize_params(%{"client_id" => "nope"}))
      )

    assert conn.status == 400
  end

  test "invalid scope is redirected as an error" do
    verifier = PKCE.generate_verifier()

    params =
      authorize_params(%{
        "scope" => "admin",
        "code_challenge" => PKCE.challenge(verifier, "S256")
      })

    conn = get_path("/oauth2/authorize?" <> URI.encode_query(params))
    [loc] = get_resp_header(conn, "location")
    assert %{"error" => "invalid_scope"} = loc |> URI.parse() |> code_from()
  end

  test "user denies consent" do
    verifier = PKCE.generate_verifier()

    params =
      authorize_params(%{
        "code_challenge" => PKCE.challenge(verifier, "S256"),
        "action" => "deny"
      })

    conn = post_form("/oauth2/authorize", params)
    [loc] = get_resp_header(conn, "location")
    assert %{"error" => "access_denied"} = loc |> URI.parse() |> code_from()
  end

  test "bad credentials re-render the login page" do
    verifier = PKCE.generate_verifier()

    params =
      authorize_params(%{
        "code_challenge" => PKCE.challenge(verifier, "S256"),
        "username" => "alice",
        "password" => "nope"
      })

    conn = post_form("/oauth2/authorize", params)
    assert conn.status == 401
    assert conn.resp_body =~ "Invalid username or password"
  end

  test "unsupported response_type" do
    conn =
      get_path(
        "/oauth2/authorize?" <> URI.encode_query(authorize_params(%{"response_type" => "token"}))
      )

    [loc] = get_resp_header(conn, "location")
    assert %{"error" => "unsupported_response_type"} = loc |> URI.parse() |> code_from()
  end
end
