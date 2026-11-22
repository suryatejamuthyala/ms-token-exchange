defmodule TokenExchange.IntrospectionTest do
  use TokenExchange.ConnCase

  defp introspect(token, client \\ {"legacy-client", "legacy-secret"}, hint \\ nil) do
    {id, secret} = client

    params =
      if hint, do: %{"token" => token, "token_type_hint" => hint}, else: %{"token" => token}

    conn = post_form("/oauth2/introspect", params, basic(id, secret))
    {conn.status, Jason.decode!(conn.resp_body)}
  end

  defp revoke(token, client \\ {"legacy-client", "legacy-secret"}) do
    {id, secret} = client
    post_form("/oauth2/revoke", %{"token" => token}, basic(id, secret))
  end

  setup do
    %{tokens: user_token(scope: "openid profile offline_access api.read")}
  end

  test "active access token", %{tokens: t} do
    {200, body} = introspect(t["access_token"])
    assert body["active"]
    assert body["sub"] == "user-alice"
    assert body["client_id"] == "legacy-client"
    assert body["token_type"] == "Bearer"
  end

  test "active refresh token for its own client only", %{tokens: t} do
    assert {200, %{"active" => true, "token_type" => "refresh_token"}} =
             introspect(t["refresh_token"], {"legacy-client", "legacy-secret"}, "refresh_token")

    assert {200, %{"active" => false}} =
             introspect(t["refresh_token"], {"service-client", "service-secret"})
  end

  test "garbage is inactive" do
    assert {200, %{"active" => false}} = introspect("nope")
  end

  test "requires client authentication", %{tokens: t} do
    conn = post_form("/oauth2/introspect", %{"token" => t["access_token"]})
    assert conn.status == 401
  end

  test "revoking an access token", %{tokens: t} do
    assert revoke(t["access_token"]).status == 200
    assert {200, %{"active" => false}} = introspect(t["access_token"])
  end

  test "another client cannot revoke my access token", %{tokens: t} do
    assert revoke(t["access_token"], {"service-client", "service-secret"}).status == 200
    assert {200, %{"active" => true}} = introspect(t["access_token"])
  end

  test "revoking a refresh token kills the family", %{tokens: t} do
    {200, %{"refresh_token" => rt2}} =
      token(
        %{"grant_type" => "refresh_token", "refresh_token" => t["refresh_token"]},
        basic("legacy-client", "legacy-secret")
      )

    assert revoke(rt2).status == 200

    assert {400, %{"error" => "invalid_grant"}} =
             token(
               %{"grant_type" => "refresh_token", "refresh_token" => rt2},
               basic("legacy-client", "legacy-secret")
             )
  end

  test "public client may use Basic auth with an empty password" do
    assert revoke("unknown", {"spa-client", ""}).status == 200
  end

  test "revoking an unknown token still returns 200" do
    assert revoke("unknown").status == 200
  end

  describe "userinfo" do
    test "returns claims for an openid token", %{tokens: t} do
      conn = get_path("/userinfo", [{"authorization", "Bearer " <> t["access_token"]}])
      assert conn.status == 200
      body = Jason.decode!(conn.resp_body)
      assert body["sub"] == "user-alice"
      assert body["name"] == "Alice Example"
      refute Map.has_key?(body, "email")
    end

    test "rejects tokens without openid" do
      at = user_token(scope: "api.read")["access_token"]
      assert get_path("/userinfo", [{"authorization", "Bearer " <> at}]).status == 401
    end

    test "rejects missing token" do
      conn = get_path("/userinfo")
      assert conn.status == 401
      assert get_resp_header(conn, "www-authenticate") != []
    end
  end
end
