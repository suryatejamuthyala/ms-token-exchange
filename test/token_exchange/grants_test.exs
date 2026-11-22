defmodule TokenExchange.GrantsTest do
  use TokenExchange.ConnCase

  describe "client_credentials" do
    test "issues an app-only token (basic auth)" do
      {200, body} =
        token(
          %{"grant_type" => "client_credentials", "scope" => "api.read"},
          basic("service-client", "service-secret")
        )

      c = claims(body["access_token"])
      assert c["sub"] == "service-client"
      assert c["scope"] == "api.read"
      refute body["refresh_token"]
      refute body["id_token"]
    end

    test "client_secret_post" do
      assert {200, _} =
               token(%{
                 "grant_type" => "client_credentials",
                 "client_id" => "service-client",
                 "client_secret" => "service-secret"
               })
    end

    test "defaults to all allowed non-OIDC scopes" do
      {200, body} =
        token(%{"grant_type" => "client_credentials"}, basic("service-client", "service-secret"))

      refute "openid" in String.split(body["scope"])
      assert "api.write" in String.split(body["scope"])
    end

    test "audience parameter" do
      {200, body} =
        token(
          %{"grant_type" => "client_credentials", "audience" => "orders-api"},
          basic("service-client", "service-secret")
        )

      assert claims(body["access_token"])["aud"] == "orders-api"
    end

    test "wrong secret" do
      assert {401, %{"error" => "invalid_client"}} =
               token(%{"grant_type" => "client_credentials"}, basic("service-client", "nope"))
    end

    test "unknown client" do
      assert {401, %{"error" => "invalid_client"}} =
               token(%{"grant_type" => "client_credentials"}, basic("ghost", "x"))
    end

    test "scope outside the client's allowance" do
      assert {400, %{"error" => "invalid_scope"}} =
               token(
                 %{"grant_type" => "client_credentials", "scope" => "admin"},
                 basic("service-client", "service-secret")
               )
    end

    test "client not registered for the grant" do
      assert {400, %{"error" => "unauthorized_client"}} =
               token(%{"grant_type" => "client_credentials"}, basic("web-client", "web-secret"))
    end
  end

  describe "token endpoint errors" do
    test "unsupported grant type" do
      assert {400, %{"error" => "unsupported_grant_type"}} =
               token(%{"grant_type" => "implicit"}, basic("service-client", "service-secret"))
    end

    test "missing grant type" do
      assert {400, %{"error" => "invalid_request"}} =
               token(%{}, basic("service-client", "service-secret"))
    end

    test "public client sending a secret" do
      assert {401, %{"error" => "invalid_client"}} =
               token(%{
                 "grant_type" => "refresh_token",
                 "client_id" => "spa-client",
                 "client_secret" => "x"
               })
    end

    test "responses are not cacheable" do
      conn =
        post_form(
          "/oauth2/token",
          %{"grant_type" => "client_credentials"},
          basic("service-client", "service-secret")
        )

      assert get_resp_header(conn, "cache-control") == ["no-store"]
    end
  end

  describe "password" do
    test "issues tokens with refresh when offline_access is requested" do
      body = user_token(scope: "openid profile offline_access")
      assert body["refresh_token"]
      assert body["id_token"]
      assert claims(body["access_token"])["sub"] == "user-alice"
    end

    test "no refresh token without offline_access" do
      refute user_token(scope: "api.read")["refresh_token"]
    end

    test "bad password" do
      assert {400, %{"error" => "invalid_grant"}} =
               token(
                 %{"grant_type" => "password", "username" => "alice", "password" => "x"},
                 basic("legacy-client", "legacy-secret")
               )
    end
  end

  describe "refresh_token" do
    setup do
      %{rt: user_token(scope: "openid profile offline_access api.read")["refresh_token"]}
    end

    defp refresh(rt, extra \\ %{}) do
      token(
        Map.merge(%{"grant_type" => "refresh_token", "refresh_token" => rt}, extra),
        basic("legacy-client", "legacy-secret")
      )
    end

    test "rotates the refresh token", %{rt: rt} do
      {200, body} = refresh(rt)
      assert body["refresh_token"] != rt
      assert {200, _} = refresh(body["refresh_token"])
    end

    test "reuse of a rotated token revokes the whole family", %{rt: rt} do
      {200, %{"refresh_token" => rt2}} = refresh(rt)
      assert {400, %{"error" => "invalid_grant", "error_description" => desc}} = refresh(rt)
      assert desc =~ "reuse"
      assert {400, %{"error" => "invalid_grant"}} = refresh(rt2)
    end

    test "can narrow but not widen scope", %{rt: rt} do
      {200, body} = refresh(rt, %{"scope" => "api.read"})
      assert body["scope"] == "api.read"

      assert {400, %{"error" => "invalid_scope"}} =
               refresh(body["refresh_token"], %{"scope" => "api.write"})
    end

    test "bound to the issuing client", %{rt: rt} do
      assert {400, %{"error" => "unauthorized_client"}} =
               token(
                 %{"grant_type" => "refresh_token", "refresh_token" => rt},
                 basic("service-client", "service-secret")
               )

      assert {400, %{"error" => "invalid_grant"}} =
               token(%{
                 "grant_type" => "refresh_token",
                 "refresh_token" => rt,
                 "client_id" => "cli-client"
               })
    end

    test "unknown token" do
      assert {400, %{"error" => "invalid_grant"}} = refresh("bogus")
    end
  end
end
