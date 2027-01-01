defmodule TokenExchange.SpiffeTest do
  use TokenExchange.ConnCase

  import ExUnit.CaptureLog

  alias TokenExchange.{Clients, Spiffe}

  @issuer "http://localhost:4000"
  @assertion_type "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe"
  @exchange "urn:ietf:params:oauth:grant-type:token-exchange"
  @at "urn:ietf:params:oauth:token-type:access_token"
  @jwt "urn:ietf:params:oauth:token-type:jwt"
  @orders "spiffe://example.org/ns/prod/sa/orders"

  defp key(kid, params \\ {:ec, "P-256"}),
    do: params |> JOSE.JWK.generate_key() |> JOSE.JWK.merge(%{"kid" => kid})

  defp public(jwk, use \\ "jwt-svid") do
    {_, map} = jwk |> JOSE.JWK.to_public() |> JOSE.JWK.to_map()
    Map.put(map, "use", use)
  end

  defp svid(jwk, claims \\ %{}, header \\ %{}) do
    claims = Map.merge(%{"sub" => @orders, "aud" => [@issuer], "exp" => now() + 300}, claims)
    alg = if match?({_, %{"kty" => "RSA"}}, JOSE.JWK.to_map(jwk)), do: "RS256", else: "ES256"
    header = Map.merge(%{"alg" => alg, "kid" => jwk.fields["kid"], "typ" => "JWT"}, header)
    {_, token} = jwk |> JOSE.JWT.sign(header, claims) |> JOSE.JWS.compact()
    token
  end

  defp authenticate(svid, extra \\ %{}) do
    %{
      "grant_type" => "client_credentials",
      "client_assertion_type" => @assertion_type,
      "client_assertion" => svid
    }
    |> Map.merge(extra)
    |> token()
  end

  defp put_config(key, value) do
    previous = Application.get_env(:token_exchange, key)
    Application.put_env(:token_exchange, key, value)
    on_exit(fn -> Application.put_env(:token_exchange, key, previous) end)
  end

  defp service(id, spiffe_id),
    do: %{
      client_id: id,
      spiffe_id: spiffe_id,
      grant_types: ["client_credentials", @exchange],
      scopes: ["api.read"],
      token_exchange: %{allow_impersonation: true, allow_delegation: true}
    }

  setup do
    jwk = key("k1")
    other = key("k1")
    x509 = key("x1")

    # Registered first so it runs last, after the config has been restored.
    on_exit(fn ->
      Clients.load!()
      Spiffe.Bundles.reload()
    end)

    put_config(:spiffe_trust_domains, [
      %{
        trust_domain: "example.org",
        bundle: %{
          "keys" => [public(key("rsa", {:rsa, 2048})), public(jwk), public(x509, "x509-svid")]
        }
      },
      %{"trust_domain" => "other.org", "bundle" => %{"keys" => [public(other)]}}
    ])

    put_config(
      :clients,
      Application.get_env(:token_exchange, :clients) ++
        [
          service("orders", @orders),
          service("batch", "spiffe://example.org/batch/*"),
          service("spiffe://example.org/self", "spiffe://example.org/self")
        ]
    )

    Clients.load!()
    Spiffe.Bundles.reload()
    %{jwk: jwk, other: other, x509: x509}
  end

  describe "client authentication" do
    test "a JWT-SVID replaces the client secret", %{jwk: jwk} do
      assert {200, body} = authenticate(svid(jwk), %{"client_id" => "orders"})
      assert claims(body["access_token"])["sub"] == "orders"
    end

    test "works with RSA keys and without a kid header" do
      rsa = key("r1", {:rsa, 2048})
      ec = key("e1")

      put_config(:spiffe_trust_domains, [
        %{trust_domain: "example.org", bundle: %{"keys" => [public(ec), public(rsa)]}}
      ])

      Spiffe.Bundles.reload()

      for jwk <- [rsa, ec] do
        no_kid = svid(JOSE.JWK.merge(jwk, %{"kid" => nil}), %{}, %{"kid" => nil})
        assert {200, _} = authenticate(svid(jwk), %{"client_id" => "orders"})
        assert {200, _} = authenticate(no_kid, %{"client_id" => "orders"})
      end
    end

    test "without client_id the SPIFFE ID is the client identifier", %{jwk: jwk} do
      self = svid(jwk, %{"sub" => "spiffe://example.org/self"})
      assert {200, body} = authenticate(self)
      assert claims(body["access_token"])["client_id"] == "spiffe://example.org/self"

      # `orders` has a different client_id, so it has to send it.
      assert {401, %{"error" => "invalid_client"}} = authenticate(svid(jwk))
    end

    test "wildcards match whole path segments only", %{jwk: jwk} do
      auth = &authenticate(svid(jwk, %{"sub" => &1}), %{"client_id" => "batch"})

      assert {200, _} = auth.("spiffe://example.org/batch/job-7")
      assert {200, _} = auth.("spiffe://example.org/batch/a/b")

      for id <- ["batch", "batch-evil", "batch/", "batch/../self", "batch/*"] do
        assert {401, %{"error" => "invalid_client"}} = auth.("spiffe://example.org/" <> id)
      end
    end

    test "the SPIFFE ID must be the one registered for the client", %{jwk: jwk} do
      token = svid(jwk, %{"sub" => "spiffe://example.org/ns/prod/sa/payments"})

      for id <- ["orders", "service-client", "spa-client"] do
        assert {401, %{"error" => "invalid_client", "error_description" => d}} =
                 authenticate(token, %{"client_id" => id})

        assert d =~ "not authorized"
      end
    end

    test "a trust domain cannot vouch for another one", %{other: other} do
      # Same kid, valid key of other.org, claiming an example.org identity.
      assert {401, %{"error_description" => d}} =
               authenticate(svid(other), %{"client_id" => "orders"})

      assert d =~ "invalid signature"
    end

    test "unknown trust domains are rejected", %{jwk: jwk} do
      token = svid(jwk, %{"sub" => "spiffe://unknown.org/orders"})
      assert {401, %{"error_description" => d}} = authenticate(token, %{"client_id" => "orders"})
      assert d =~ "no trust bundle"
    end

    test "x509-svid authorities cannot sign JWT-SVIDs", %{x509: x509} do
      assert {401, _} = authenticate(svid(x509), %{"client_id" => "orders"})
    end

    test "the audience must be this issuer and nothing else", %{jwk: jwk} do
      assert {200, _} = authenticate(svid(jwk, %{"aud" => @issuer}), %{"client_id" => "orders"})

      for aud <- [nil, [], "other", [@issuer, "other"], @issuer <> "/oauth2/token"] do
        assert {401, %{"error_description" => d}} =
                 authenticate(svid(jwk, %{"aud" => aud}), %{"client_id" => "orders"})

        assert d =~ "audience"
      end
    end

    test "expired SVIDs, missing exp and wrong typ are rejected", %{jwk: jwk} do
      for {token, reason} <- [
            {svid(jwk, %{"exp" => now() - 60}), "expired"},
            {svid(jwk, %{"exp" => nil}), "exp"},
            {svid(jwk, %{}, %{"typ" => "at+jwt"}), "typ"},
            {"garbage", "malformed"}
          ] do
        assert {401, %{"error" => "invalid_client", "error_description" => d}} =
                 authenticate(token, %{"client_id" => "orders"})

        assert d =~ reason
      end
    end

    test "unsigned and HMAC-with-public-key tokens are rejected", %{jwk: jwk} do
      [_, payload, _] = String.split(svid(jwk), ".")
      none = Base.url_encode64(~s({"alg":"none"}), padding: false)
      assert {401, _} = authenticate("#{none}.#{payload}.", %{"client_id" => "orders"})

      {_, pem} = jwk |> JOSE.JWK.to_public() |> JOSE.JWK.to_pem()

      {_, forged} =
        pem
        |> JOSE.JWK.from_oct()
        |> JOSE.JWT.sign(%{"alg" => "HS256", "kid" => "k1"}, %{
          "sub" => @orders,
          "aud" => @issuer,
          "exp" => now() + 300
        })
        |> JOSE.JWS.compact()

      assert {401, _} = authenticate(forged, %{"client_id" => "orders"})
    end

    test "only one authentication method per request", %{jwk: jwk} do
      assert {400, %{"error" => "invalid_request"}} =
               authenticate(svid(jwk), %{"client_id" => "orders", "client_secret" => "x"})

      params = %{
        "grant_type" => "client_credentials",
        "client_assertion_type" => @assertion_type,
        "client_assertion" => svid(jwk)
      }

      assert {400, %{"error" => "invalid_request"}} =
               token(params, basic("service-client", "service-secret"))
    end

    test "incomplete or unsupported assertions do not fall back to other methods", %{jwk: jwk} do
      secret = %{"client_id" => "service-client", "client_secret" => "service-secret"}
      base = Map.put(secret, "grant_type", "client_credentials")

      assert {401, _} = token(Map.put(base, "client_assertion", svid(jwk)))
      assert {401, _} = token(Map.put(base, "client_assertion_type", "urn:x"))

      assert {401, _} =
               token(%{
                 "grant_type" => "client_credentials",
                 "client_id" => "orders",
                 "client_assertion_type" => @assertion_type
               })
    end

    test "a SPIFFE client without a secret cannot use secret authentication" do
      for secret <- ["", "nil", "x"] do
        assert {401, %{"error" => "invalid_client"}} =
                 token(%{"grant_type" => "client_credentials"}, basic("orders", secret))
      end

      assert {401, _} = token(%{"grant_type" => "client_credentials", "client_id" => "orders"})
    end

    test "works on introspection", %{jwk: jwk} do
      conn =
        post_form("/oauth2/introspect", %{
          "client_id" => "orders",
          "client_assertion_type" => @assertion_type,
          "client_assertion" => svid(jwk),
          "token" => service_token()
        })

      assert %{"active" => true} = Jason.decode!(conn.resp_body)
    end
  end

  describe "token exchange" do
    defp exchange(jwk, params) do
      authenticate(
        svid(jwk),
        Map.merge(%{"client_id" => "orders", "grant_type" => @exchange}, params)
      )
    end

    test "a JWT-SVID as actor token records the workload in act", %{jwk: jwk} do
      assert {200, body} =
               exchange(jwk, %{
                 "subject_token" => user_token()["access_token"],
                 "subject_token_type" => @at,
                 "actor_token" => svid(jwk, %{"iss" => "https://spire.example.org"}),
                 "actor_token_type" => @jwt
               })

      c = claims(body["access_token"])
      assert c["sub"] == "user-alice"
      assert c["act"] == %{"sub" => @orders, "iss" => "spiffe://example.org"}
    end

    test "a JWT-SVID as subject token; extra SVID claims are not trusted", %{jwk: jwk} do
      subject = svid(jwk, %{"email" => "ceo@example.org", "act" => %{"sub" => "admin"}})

      assert {200, body} =
               exchange(jwk, %{"subject_token" => subject, "subject_token_type" => @jwt})

      c = claims(body["access_token"])
      assert c["sub"] == @orders
      assert c["subject_iss"] == "spiffe://example.org"
      refute Map.has_key?(c, "email")
      refute Map.has_key?(c, "act")
    end

    test "an invalid SVID is rejected", %{jwk: jwk, other: other} do
      for bad <- [svid(other), svid(jwk, %{"aud" => "other"})] do
        assert {400, %{"error" => "invalid_grant"}} =
                 exchange(jwk, %{"subject_token" => bad, "subject_token_type" => @jwt})
      end
    end

    test "a workload cannot pass as the user in on-behalf-of", %{jwk: jwk} do
      {200, body} =
        exchange(jwk, %{
          "subject_token" => svid(jwk),
          "subject_token_type" => @jwt,
          "audience" => "service-client"
        })

      assert {400, %{"error" => "invalid_grant", "error_description" => d}} =
               token(
                 %{
                   "grant_type" => "urn:ietf:params:oauth:grant-type:jwt-bearer",
                   "requested_token_use" => "on_behalf_of",
                   "assertion" => body["access_token"]
                 },
                 basic("service-client", "service-secret")
               )

      assert d =~ "workload"
    end
  end

  describe "binding tokens to the client" do
    defp strict(id, spiffe_id, extra \\ %{}) do
      policy = %{
        allow_impersonation: true,
        allow_delegation: true,
        require_own_actor: true,
        require_subject_audience: true
      }

      id |> service(spiffe_id) |> Map.merge(extra) |> Map.put(:token_exchange, policy)
    end

    setup do
      put_config(
        :clients,
        Application.get_env(:token_exchange, :clients) ++
          [
            strict("strict", "spiffe://example.org/strict", %{client_secret: "s3"}),
            strict("fleet", "spiffe://example.org/fleet/*"),
            strict("secret-only", nil, %{client_secret: "s3"})
          ]
      )

      Clients.load!()
    end

    defp as(jwk, client, path, params) do
      %{"client_id" => client, "grant_type" => @exchange, "subject_token_type" => @at}
      |> Map.merge(params)
      |> then(&authenticate(svid(jwk, %{"sub" => "spiffe://example.org/" <> path}), &1))
    end

    defp user_for(audience), do: user_token(audience: audience)["access_token"]

    defp own_token(id) do
      params = %{"grant_type" => "client_credentials"}
      {200, body} = token(params, basic(id, "s3"))
      body["access_token"]
    end

    test "the actor must be the workload that logged in", %{jwk: jwk} do
      actor = &svid(jwk, %{"sub" => "spiffe://example.org/" <> &1})

      exchange = fn client, path, actor_path ->
        as(jwk, client, path, %{
          "subject_token" => user_for(client),
          "actor_token" => actor.(actor_path),
          "actor_token_type" => @jwt
        })
      end

      assert {200, body} = exchange.("strict", "strict", "strict")
      assert claims(body["access_token"])["act"]["sub"] == "spiffe://example.org/strict"
      assert {200, _} = exchange.("fleet", "fleet/a", "fleet/a")

      for {client, path, other} <- [
            {"strict", "strict", "ns/prod/sa/orders"},
            # Same client and a matching wildcard, but another workload.
            {"fleet", "fleet/a", "fleet/b"}
          ] do
        assert {400, %{"error" => "invalid_grant", "error_description" => d}} =
                 exchange.(client, path, other)

        assert d =~ "does not belong"
      end
    end

    test "a client that logs in with a secret can use its own SVID or token", %{jwk: jwk} do
      exchange = fn id, actor, type ->
        token(
          %{
            "grant_type" => @exchange,
            "subject_token" => user_for(id),
            "subject_token_type" => @at,
            "actor_token" => actor,
            "actor_token_type" => type
          },
          basic(id, "s3")
        )
      end

      own_svid = svid(jwk, %{"sub" => "spiffe://example.org/strict"})
      assert {200, _} = exchange.("strict", own_svid, @jwt)
      assert {200, _} = exchange.("strict", own_token("strict"), @at)
      assert {200, _} = exchange.("secret-only", own_token("secret-only"), @at)

      for {actor, type} <- [
            {own_svid, @jwt},
            {own_token("strict"), @at},
            {service_token(), @at},
            {user_for("secret-only"), @at}
          ] do
        assert {400, %{"error" => "invalid_grant"}} = exchange.("secret-only", actor, type)
      end
    end

    test "an exchanged token does not count as the client's own", %{jwk: jwk} do
      # Issued to `strict`, but about Alice.
      {200, body} = as(jwk, "strict", "strict", %{"subject_token" => user_for("strict")})

      assert {400, %{"error_description" => d}} =
               as(jwk, "strict", "strict", %{
                 "subject_token" => user_for("strict"),
                 "actor_token" => body["access_token"],
                 "actor_token_type" => @at
               })

      assert d =~ "does not belong"
    end

    test "the subject token must be addressed to the client", %{jwk: jwk} do
      assert {200, _} = as(jwk, "strict", "strict", %{"subject_token" => user_for("strict")})

      for audience <- ["orders", nil] do
        assert {400, %{"error" => "invalid_grant", "error_description" => d}} =
                 as(jwk, "strict", "strict", %{"subject_token" => user_for(audience)})

        assert d =~ "not issued for this client"
      end
    end

    test "an SVID as subject must be the client's own", %{jwk: jwk} do
      exchange = fn path ->
        as(jwk, "strict", "strict", %{
          "subject_token" => svid(jwk, %{"sub" => "spiffe://example.org/" <> path}),
          "subject_token_type" => @jwt
        })
      end

      assert {200, _} = exchange.("strict")
      assert {400, %{"error" => "invalid_grant"}} = exchange.("self")
    end

    test "both checks are off unless configured", %{jwk: jwk} do
      assert {200, _} =
               as(jwk, "orders", "ns/prod/sa/orders", %{
                 "subject_token" => user_for("someone-else"),
                 "actor_token" => svid(jwk, %{"sub" => "spiffe://example.org/other"}),
                 "actor_token_type" => @jwt
               })
    end

    test "a value that is not a boolean stops the boot" do
      for key <- ["require_own_actor", "require_subject_audience"], value <- ["true", 1, nil] do
        client = Map.put(service("a", @orders), :token_exchange, %{key => value})
        put_config(:clients, [client])
        assert_raise ArgumentError, ~r/must be true or false/, fn -> Clients.load!() end
      end
    end
  end

  describe "bundles" do
    @tag :tmp_dir
    test "a bundle file picks up rotated keys and survives a bad refresh", %{tmp_dir: dir} do
      path = Path.join(dir, "bundle.json")
      [old, new] = [key("old"), key("new")]
      write = &File.write!(path, Jason.encode!(%{"keys" => [public(&1)]}))
      auth = &(authenticate(svid(&1), %{"client_id" => "orders"}) |> elem(0))

      refresh = fn ->
        send(Spiffe.Bundles, {:refresh, "example.org"})
        :sys.get_state(Spiffe.Bundles)
      end

      write.(old)
      put_config(:spiffe_trust_domains, [%{trust_domain: "example.org", bundle_path: path}])
      Spiffe.Bundles.reload()
      assert {auth.(old), auth.(new)} == {200, 401}

      write.(new)
      refresh.()
      assert {auth.(old), auth.(new)} == {401, 200}

      File.write!(path, "not json")
      assert capture_log(refresh) =~ "could not load SPIFFE bundle for example.org"
      assert auth.(new) == 200
    end

    test "removing a trust domain drops its keys", %{jwk: jwk} do
      put_config(:spiffe_trust_domains, [])
      Spiffe.Bundles.reload()
      assert {401, _} = authenticate(svid(jwk), %{"client_id" => "orders"})
    end

    test "misconfigured trust domains stop the boot" do
      Process.flag(:trap_exit, true)
      bundle = %{"keys" => []}

      for entry <- [
            %{trust_domain: "Example.org", bundle: bundle},
            %{trust_domain: "a.org"},
            %{trust_domain: "a.org", bundle: bundle, bundle_path: "/x"},
            %{trust_domain: "a.org", bundle_endpoint: "http://a.org/bundle"}
          ] do
        put_config(:spiffe_trust_domains, [entry])
        assert_raise ArgumentError, fn -> Spiffe.Bundles.init([]) end
      end
    end
  end

  describe "registration" do
    test "invalid spiffe_id settings are refused at load" do
      for client <- [
            service("a", "https://example.org/x"),
            service("a", "spiffe://example.org"),
            service("a", "spiffe://example.org/x*"),
            service("a", "spiffe://example.org/*/x"),
            Map.put(service("a", @orders), :public, true),
            service("a", nil)
          ] do
        put_config(:clients, [client])
        assert_raise ArgumentError, fn -> Clients.load!() end
      end

      put_config(:clients, [service("a", "spiffe://example.org/*")])
      assert Clients.load!() == :ok
    end
  end

  test "discovery advertises spiffe_jwt only when a trust domain is configured" do
    methods = fn ->
      meta = Jason.decode!(get_path("/.well-known/openid-configuration").resp_body)

      for e <- ~w(token introspection revocation),
          do: meta["#{e}_endpoint_auth_methods_supported"]
    end

    assert Enum.all?(methods.(), &("spiffe_jwt" in &1))
    put_config(:spiffe_trust_domains, [])
    refute Enum.any?(methods.(), &("spiffe_jwt" in &1))
  end
end
