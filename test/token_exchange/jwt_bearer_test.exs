defmodule TokenExchange.JwtBearerTest do
  use TokenExchange.ConnCase

  @grant "urn:ietf:params:oauth:grant-type:jwt-bearer"

  defp obo(assertion, extra \\ %{}) do
    token(
      Map.merge(
        %{
          "grant_type" => @grant,
          "requested_token_use" => "on_behalf_of",
          "assertion" => assertion,
          "scope" => "downstream.read"
        },
        extra
      ),
      basic("service-client", "service-secret")
    )
  end

  test "on-behalf-of: user token addressed to the middle tier" do
    user_at = user_token(scope: "openid api.read", audience: "service-client")["access_token"]
    {200, body} = obo(user_at, %{"audience" => "downstream-api"})

    c = claims(body["access_token"])
    assert c["sub"] == "user-alice"
    assert c["aud"] == "downstream-api"
    assert c["act"] == %{"sub" => "service-client"}
    assert c["scope"] == "downstream.read"
  end

  test "on-behalf-of rejects tokens not addressed to the caller" do
    user_at = user_token(scope: "api.read")["access_token"]
    assert {400, %{"error" => "invalid_grant", "error_description" => d}} = obo(user_at)
    assert d =~ "audience"
  end

  test "on-behalf-of rejects app-only tokens" do
    app = service_token(%{"audience" => "orders-api"})
    # app token addressed to service-client itself
    app_self = service_token()
    assert {400, %{"error" => "invalid_grant"}} = obo(app)
    assert {400, %{"error" => "invalid_grant", "error_description" => d}} = obo(app_self)
    assert d =~ "user token"
  end

  test "unsupported requested_token_use" do
    assert {400, %{"error" => "invalid_request"}} =
             obo("x", %{"requested_token_use" => "something"})
  end

  test "missing assertion" do
    assert {400, %{"error" => "invalid_request"}} =
             token(
               %{"grant_type" => @grant, "requested_token_use" => "on_behalf_of"},
               basic("service-client", "service-secret")
             )
  end

  describe "RFC 7523 assertion grant" do
    setup do
      jwk = JOSE.JWK.generate_key({:rsa, 2048})
      {_, pub} = jwk |> JOSE.JWK.to_public() |> JOSE.JWK.to_map()
      previous = Application.get_env(:token_exchange, :trusted_issuers)

      Application.put_env(:token_exchange, :trusted_issuers, [
        %{issuer: "https://partner.example", jwks: %{"keys" => [pub]}}
      ])

      on_exit(fn -> Application.put_env(:token_exchange, :trusted_issuers, previous) end)
      %{jwk: jwk}
    end

    test "accepts an assertion addressed to this server", %{jwk: jwk} do
      assertion =
        sign_external(jwk, %{
          "iss" => "https://partner.example",
          "sub" => "partner-user-9",
          "aud" => "http://localhost:4000/oauth2/token",
          "exp" => now() + 120
        })

      {200, body} =
        token(
          %{"grant_type" => @grant, "assertion" => assertion, "scope" => "api.read"},
          basic("service-client", "service-secret")
        )

      c = claims(body["access_token"])
      assert c["sub"] == "partner-user-9"
      assert c["subject_iss"] == "https://partner.example"
    end

    test "rejects an assertion with the wrong audience", %{jwk: jwk} do
      assertion =
        sign_external(jwk, %{
          "iss" => "https://partner.example",
          "sub" => "u",
          "aud" => "someone-else",
          "exp" => now() + 120
        })

      assert {400, %{"error" => "invalid_grant"}} =
               token(
                 %{"grant_type" => @grant, "assertion" => assertion},
                 basic("service-client", "service-secret")
               )
    end
  end
end
