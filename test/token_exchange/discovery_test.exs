defmodule TokenExchange.DiscoveryTest do
  use TokenExchange.ConnCase

  test "health" do
    assert %{status: 200} = get_path("/health")
  end

  test "openid configuration advertises all grants and PKCE" do
    conn = get_path("/.well-known/openid-configuration")
    meta = Jason.decode!(conn.resp_body)

    assert meta["issuer"] == "http://localhost:4000"
    assert "S256" in meta["code_challenge_methods_supported"]

    for grant <- [
          "authorization_code",
          "client_credentials",
          "refresh_token",
          "password",
          "urn:ietf:params:oauth:grant-type:device_code",
          "urn:ietf:params:oauth:grant-type:token-exchange",
          "urn:ietf:params:oauth:grant-type:jwt-bearer"
        ] do
      assert grant in meta["grant_types_supported"]
    end

    assert get_path("/.well-known/oauth-authorization-server").resp_body == conn.resp_body
  end

  test "jwks exposes only the public key" do
    %{"keys" => [key]} = get_path("/.well-known/jwks.json").resp_body |> Jason.decode!()
    assert key["kty"] == "RSA"
    assert key["kid"]
    refute Map.has_key?(key, "d")
  end

  test "unknown route" do
    assert %{status: 404} = get_path("/nope")
  end

  test "cors preflight" do
    conn =
      Plug.Test.conn(:options, "/oauth2/token")
      |> put_req_header("origin", "http://localhost:3000")
      |> call()

    assert conn.status == 204
    assert get_resp_header(conn, "access-control-allow-origin") == ["http://localhost:3000"]
  end
end
