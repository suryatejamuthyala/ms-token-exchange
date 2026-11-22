defmodule TokenExchange.TokenExchangeTest do
  use TokenExchange.ConnCase

  @grant "urn:ietf:params:oauth:grant-type:token-exchange"
  @at "urn:ietf:params:oauth:token-type:access_token"
  @jwt "urn:ietf:params:oauth:token-type:jwt"

  defp exchange(params, client \\ {"service-client", "service-secret"}) do
    {id, secret} = client
    token(Map.merge(%{"grant_type" => @grant}, params), basic(id, secret))
  end

  setup do
    %{user_at: user_token(scope: "openid profile api.read")["access_token"]}
  end

  test "impersonation: subject keeps identity, no act claim", %{user_at: at} do
    {200, body} =
      exchange(%{
        "subject_token" => at,
        "subject_token_type" => @at,
        "audience" => "downstream-api"
      })

    assert body["issued_token_type"] == @at
    assert body["token_type"] == "Bearer"

    c = claims(body["access_token"])
    assert c["sub"] == "user-alice"
    assert c["aud"] == "downstream-api"
    assert c["client_id"] == "service-client"
    refute Map.has_key?(c, "act")
    # scope is capped by subject token scope ∩ client scopes
    assert Enum.sort(String.split(c["scope"])) == ["api.read", "openid", "profile"]
  end

  test "delegation: act claim names the actor", %{user_at: at} do
    actor = service_token()

    {200, body} =
      exchange(%{
        "subject_token" => at,
        "subject_token_type" => @at,
        "actor_token" => actor,
        "actor_token_type" => @at,
        "audience" => "orders-api"
      })

    c = claims(body["access_token"])
    assert c["sub"] == "user-alice"
    assert c["act"] == %{"sub" => "service-client"}
  end

  test "delegation chains nest previous actors", %{user_at: at} do
    actor = service_token()

    params = %{
      "subject_token" => at,
      "subject_token_type" => @at,
      "actor_token" => actor,
      "actor_token_type" => @at
    }

    {200, first} = exchange(params)
    {200, second} = exchange(%{params | "subject_token" => first["access_token"]})

    assert claims(second["access_token"])["act"] == %{
             "sub" => "service-client",
             "act" => %{"sub" => "service-client"}
           }
  end

  test "down-scoping", %{user_at: at} do
    {200, body} =
      exchange(%{"subject_token" => at, "subject_token_type" => @at, "scope" => "api.read"})

    assert body["scope"] == "api.read"

    assert {400, %{"error" => "invalid_scope"}} =
             exchange(%{
               "subject_token" => at,
               "subject_token_type" => @at,
               "scope" => "api.write"
             })
  end

  test "requested_token_type jwt", %{user_at: at} do
    {200, body} =
      exchange(%{
        "subject_token" => at,
        "subject_token_type" => @at,
        "requested_token_type" => @jwt
      })

    assert body["issued_token_type"] == @jwt
    assert body["token_type"] == "N_A"
  end

  test "audience not allowed", %{user_at: at} do
    assert {400, %{"error" => "invalid_target"}} =
             exchange(%{
               "subject_token" => at,
               "subject_token_type" => @at,
               "audience" => "payroll-api"
             })
  end

  test "invalid subject token" do
    assert {400, %{"error" => "invalid_grant"}} =
             exchange(%{"subject_token" => "garbage", "subject_token_type" => @at})
  end

  test "revoked subject token", %{user_at: at} do
    post_form("/oauth2/revoke", %{"token" => at}, basic("legacy-client", "legacy-secret"))

    assert {400, %{"error" => "invalid_grant"}} =
             exchange(%{"subject_token" => at, "subject_token_type" => @at})
  end

  test "missing / unsupported token types", %{user_at: at} do
    assert {400, %{"error" => "invalid_request"}} = exchange(%{"subject_token" => at})
    assert {400, %{"error" => "invalid_request"}} = exchange(%{"subject_token_type" => @at})

    assert {400, %{"error" => "invalid_request"}} =
             exchange(%{
               "subject_token" => at,
               "subject_token_type" => "urn:ietf:params:oauth:token-type:saml2"
             })

    assert {400, %{"error" => "invalid_request"}} =
             exchange(%{
               "subject_token" => at,
               "subject_token_type" => @at,
               "requested_token_type" => "urn:x"
             })
  end

  test "client not permitted to exchange", %{user_at: at} do
    assert {400, %{"error" => "unauthorized_client"}} =
             exchange(
               %{"subject_token" => at, "subject_token_type" => @at},
               {"legacy-client", "legacy-secret"}
             )
  end

  describe "external (trusted) issuer" do
    setup do
      jwk = JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.merge(%{"kid" => "ext-1"})
      {_, pub} = jwk |> JOSE.JWK.to_public() |> JOSE.JWK.to_map()
      previous = Application.get_env(:token_exchange, :trusted_issuers)

      Application.put_env(:token_exchange, :trusted_issuers, [
        %{issuer: "https://idp.example.com", jwks: %{"keys" => [pub]}}
      ])

      on_exit(fn -> Application.put_env(:token_exchange, :trusted_issuers, previous) end)
      %{jwk: jwk}
    end

    defp ext_claims(extra \\ %{}) do
      Map.merge(
        %{
          "iss" => "https://idp.example.com",
          "sub" => "ext-user-1",
          "aud" => "service-client",
          "exp" => now() + 300,
          "scope" => "api.read"
        },
        extra
      )
    end

    test "exchanges a token from a trusted IdP", %{jwk: jwk} do
      ext = sign_external(jwk, ext_claims(%{"email" => "x@example.com"}))

      {200, body} =
        exchange(%{
          "subject_token" => ext,
          "subject_token_type" => @jwt,
          "audience" => "downstream-api"
        })

      c = claims(body["access_token"])
      assert c["iss"] == "http://localhost:4000"
      assert c["sub"] == "ext-user-1"
      assert c["subject_iss"] == "https://idp.example.com"
      assert c["email"] == "x@example.com"
    end

    test "may_act restricts who may act", %{jwk: jwk} do
      ext = sign_external(jwk, ext_claims(%{"may_act" => %{"sub" => "someone-else"}}))
      actor = service_token()

      assert {400, %{"error" => "invalid_grant"}} =
               exchange(%{
                 "subject_token" => ext,
                 "subject_token_type" => @jwt,
                 "actor_token" => actor,
                 "actor_token_type" => @at
               })

      ext_ok = sign_external(jwk, ext_claims(%{"may_act" => %{"sub" => "service-client"}}))

      assert {200, _} =
               exchange(%{
                 "subject_token" => ext_ok,
                 "subject_token_type" => @jwt,
                 "actor_token" => actor,
                 "actor_token_type" => @at
               })
    end

    test "expired external token", %{jwk: jwk} do
      ext = sign_external(jwk, ext_claims(%{"exp" => now() - 3600}))

      assert {400, %{"error" => "invalid_grant", "error_description" => d}} =
               exchange(%{"subject_token" => ext, "subject_token_type" => @jwt})

      assert d =~ "expired"
    end

    test "token signed by an unknown key", %{jwk: _} do
      rogue = JOSE.JWK.generate_key({:rsa, 2048})
      ext = sign_external(rogue, ext_claims())

      assert {400, %{"error" => "invalid_grant"}} =
               exchange(%{"subject_token" => ext, "subject_token_type" => @jwt})
    end

    test "untrusted issuer", %{jwk: jwk} do
      ext = sign_external(jwk, ext_claims(%{"iss" => "https://other.example.com"}))

      assert {400, %{"error" => "invalid_grant"}} =
               exchange(%{"subject_token" => ext, "subject_token_type" => @jwt})
    end
  end
end
