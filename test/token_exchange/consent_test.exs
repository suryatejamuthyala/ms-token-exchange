defmodule TokenExchange.ConsentTest do
  use TokenExchange.ConnCase

  alias TokenExchange.{Clients, Consents, Store}

  @exchange "urn:ietf:params:oauth:grant-type:token-exchange"
  @at "urn:ietf:params:oauth:token-type:access_token"
  @consent "urn:x-token-exchange:token-type:consent"

  defp agent(id, overrides \\ %{}) do
    Map.merge(
      %{
        client_id: id,
        client_secret: "s3",
        name: "Morning <agent>",
        grant_types: ["client_credentials", @exchange],
        scopes: ["calendar.read", "mail.send.self", "portfolio.trade"],
        scope_descriptions: %{"calendar.read": "Read your calendar"},
        token_exchange: %{
          "allowed_audiences" => ["calendar-api", "mail-api", "helper"],
          "allow_delegation" => true,
          "standing_consent" => %{
            "scopes" => ["calendar.read", "mail.send.self"],
            "max_days" => 30
          }
        }
      },
      overrides
    )
  end

  defp load(clients) do
    previous = Application.get_env(:token_exchange, :clients)
    Application.put_env(:token_exchange, :clients, previous ++ clients)
    on_exit(fn -> Application.put_env(:token_exchange, :clients, previous) && Clients.load!() end)
    Clients.load!()
  end

  setup do
    load([
      agent("briefing"),
      agent("other"),
      agent("helper", %{
        grant_types: [@exchange, "urn:ietf:params:oauth:grant-type:jwt-bearer"],
        token_exchange: %{allow_impersonation: true, allow_delegation: true}
      })
    ])

    :ok
  end

  defp ask(overrides \\ %{}, client \\ "briefing") do
    params =
      Map.merge(
        %{
          "login_hint" => "alice",
          "purpose" => "Email me my meetings <b>every</b> morning",
          "scope" => "calendar.read mail.send.self",
          "audience" => "calendar-api mail-api"
        },
        overrides
      )

    conn = post_form("/oauth2/consent_request", params, basic(client, "s3"))
    {conn.status, Jason.decode!(conn.resp_body)}
  end

  defp ask!(overrides \\ %{}) do
    {200, %{"consent_id" => id}} = ask(overrides)
    id
  end

  defp answer(id, action \\ "approve", username \\ "alice", password \\ "password123") do
    post_form("/consent/#{id}", %{
      "username" => username,
      "password" => password,
      "action" => action
    })
  end

  defp approved(overrides \\ %{}) do
    id = ask!(overrides)
    assert answer(id).status == 200
    id
  end

  defp own_token(client) do
    {200, body} = token(%{"grant_type" => "client_credentials"}, basic(client, "s3"))
    body["access_token"]
  end

  defp use_consent(id, overrides \\ %{}, client \\ "briefing") do
    %{
      "grant_type" => @exchange,
      "subject_token" => id,
      "subject_token_type" => @consent,
      "actor_token" => own_token(client),
      "actor_token_type" => @at,
      "audience" => "calendar-api",
      "scope" => "calendar.read"
    }
    |> Map.merge(overrides)
    |> Map.reject(fn {_, v} -> is_nil(v) end)
    |> token(basic(client, "s3"))
  end

  describe "asking" do
    test "returns a link for the user" do
      assert {200, %{"consent_id" => id, "consent_uri" => uri, "expires_in" => 600}} = ask()
      assert uri == "http://localhost:4000/consent/#{id}"
    end

    test "every limit has to be stated and allowed" do
      for {overrides, error} <- [
            {%{"login_hint" => ""}, "invalid_request"},
            {%{"purpose" => " "}, "invalid_request"},
            {%{"purpose" => String.duplicate("x", 201)}, "invalid_request"},
            {%{"scope" => ""}, "invalid_scope"},
            # The client has this scope, but not for unattended use.
            {%{"scope" => "portfolio.trade"}, "invalid_scope"},
            {%{"audience" => ""}, "invalid_target"},
            {%{"audience" => "payroll-api"}, "invalid_target"},
            {%{"days" => "31"}, "invalid_request"},
            {%{"days" => "0"}, "invalid_request"},
            {%{"days" => "5x"}, "invalid_request"}
          ] do
        assert {400, %{"error" => ^error}} = ask(overrides)
      end
    end

    test "needs authentication and the policy" do
      assert {401, _} = ask(%{}, "nobody")
      assert {400, %{"error" => "unauthorized_client"}} = ask(%{}, "helper")
    end
  end

  describe "the user's decision" do
    test "the page shows who, why, what and how long, escaped" do
      body = get_path("/consent/#{ask!(%{"days" => "7"})}").resp_body
      assert body =~ "Morning &lt;agent&gt;"
      assert body =~ "Email me my meetings &lt;b&gt;every&lt;/b&gt; morning"
      assert body =~ "Read your calendar"
      assert body =~ "mail.send.self"
      assert body =~ "calendar-api, mail-api"
      assert body =~ "7 days"
    end

    test "nothing works before approval or after denial" do
      id = ask!()
      assert {400, %{"error" => "authorization_pending"}} = use_consent(id)
      assert answer(id, "deny").status == 200
      assert {400, %{"error" => "access_denied"}} = use_consent(id)
      assert answer(id, "approve").status == 404
    end

    test "only the named user can approve, with the right password" do
      id = ask!()
      assert answer(id, "approve", "alice", "wrong").status == 401
      assert answer(id, "approve", "bob").status == 403
      assert answer(id, "something-else").status == 404
      assert {400, %{"error" => "authorization_pending"}} = use_consent(id)
      assert answer(id).status == 200
      assert {200, _} = use_consent(id)
    end

    test "unknown requests" do
      assert get_path("/consent/nope").status == 404
      assert answer("nope").status == 404
    end
  end

  describe "using a consent" do
    test "gives a short token that names the user, the agent and the consent" do
      id = approved()
      assert {200, body} = use_consent(id)
      refute Map.has_key?(body, "refresh_token")
      assert body["expires_in"] == 900

      c = claims(body["access_token"])
      assert c["sub"] == "user-alice"
      assert c["aud"] == "calendar-api"
      assert c["scope"] == "calendar.read"
      assert c["act"] == %{"sub" => "briefing"}
      assert c["consent_id"] == id

      # It can be used again tomorrow.
      assert {200, _} = use_consent(id, %{"audience" => "mail-api", "scope" => "mail.send.self"})
    end

    test "stays within what the user approved" do
      id = approved(%{"scope" => "calendar.read", "audience" => "calendar-api"})

      assert {400, %{"error" => "invalid_scope"}} =
               use_consent(id, %{"scope" => "mail.send.self"})

      for aud <- ["mail-api", nil] do
        assert {400, %{"error" => "invalid_target"}} = use_consent(id, %{"audience" => aud})
      end

      assert {200, body} = use_consent(id, %{"scope" => nil})
      assert body["scope"] == "calendar.read"
    end

    test "belongs to one client" do
      assert {400, %{"error" => "invalid_grant"}} = use_consent(approved(), %{}, "other")
    end

    test "needs the agent's own actor token" do
      id = approved()
      assert {400, _} = use_consent(id, %{"actor_token" => nil, "actor_token_type" => nil})

      assert {400, %{"error" => "invalid_grant"}} =
               use_consent(id, %{"actor_token" => own_token("other")})
    end

    test "tightening the client's policy applies to existing consents" do
      id = approved()

      load([
        agent("briefing", %{
          token_exchange: %{
            allow_delegation: true,
            standing_consent: %{scopes: ["mail.send.self"]}
          }
        })
      ])

      assert {400, %{"error" => "invalid_scope"}} = use_consent(id)
      load([agent("briefing", %{token_exchange: %{allow_delegation: true}})])
      assert {400, %{"error" => "unauthorized_client"}} = use_consent(id)
    end

    test "ends on its date, and no token outlives it" do
      id = approved(%{"days" => "1"})
      {:ok, consent} = Consents.get(id)
      assert_in_delta consent.expires_at, now() + 86_400, 2

      GenServer.call(Consents, {:put, %{consent | expires_at: now() + 60}})
      assert {200, %{"expires_in" => ttl}} = use_consent(id)
      assert ttl in 58..60

      GenServer.call(Consents, {:put, %{consent | expires_at: now()}})
      assert {400, %{"error" => "invalid_grant"}} = use_consent(id)
    end
  end

  describe "passing it on" do
    setup do
      id = approved(%{"audience" => "helper", "scope" => "calendar.read"})
      {200, body} = use_consent(id, %{"audience" => "helper"})
      %{id: id, token: body["access_token"]}
    end

    defp onward(token, params \\ %{}) do
      %{"grant_type" => @exchange, "subject_token" => token, "subject_token_type" => @at}
      |> Map.merge(params)
      |> token(basic("helper", "s3"))
    end

    test "a second agent keeps the consent and can't widen it", %{id: id, token: token} do
      assert {200, body} = onward(token)
      assert claims(body["access_token"])["consent_id"] == id
      assert body["scope"] == "calendar.read"
      assert {400, %{"error" => "invalid_scope"}} = onward(token, %{"scope" => "mail.send.self"})
    end

    test "a client without any of the scopes gets nothing", %{token: token} do
      load([
        agent("helper", %{scopes: ["other"], token_exchange: %{allow_impersonation: true}})
      ])

      assert {400, %{"error" => "invalid_scope"}} = onward(token)
    end

    test "on-behalf-of is refused, because it could widen scopes", %{token: token} do
      assert {400, %{"error" => "invalid_grant", "error_description" => d}} =
               token(
                 %{
                   "grant_type" => "urn:ietf:params:oauth:grant-type:jwt-bearer",
                   "requested_token_use" => "on_behalf_of",
                   "assertion" => token
                 },
                 basic("helper", "s3")
               )

      assert d =~ "standing consent"
    end

    test "revoking ends issued tokens everywhere the server is asked", %{id: id, token: token} do
      introspect = fn ->
        conn = post_form("/oauth2/introspect", %{"token" => token}, basic("helper", "s3"))
        Jason.decode!(conn.resp_body)
      end

      assert %{"active" => true, "consent_id" => ^id} = introspect.()
      :ok = Consents.revoke(id, "user-alice")
      assert introspect.() == %{"active" => false}
      assert {400, %{"error" => "invalid_grant"}} = onward(token)
      assert {400, %{"error" => "invalid_grant"}} = use_consent(id, %{"audience" => "helper"})
    end
  end

  describe "the user's overview" do
    defp sign_in(username) do
      post_form("/consents", %{"username" => username, "password" => "password123"})
    end

    defp session(conn) do
      [_, session] = Regex.run(~r/name="session" value="([^"]+)"/, conn.resp_body)
      session
    end

    test "lists active consents with their last use, and revokes them" do
      id = approved()
      ask!()
      page = sign_in("alice")
      assert page.resp_body =~ "Not used yet"
      assert page.resp_body |> String.split(~s(class="card")) |> length() == 2

      {200, _} = use_consent(id)
      :sys.get_state(Consents)
      assert sign_in("alice").resp_body =~ "Last used"

      page = post_form("/consents", %{"session" => session(page), "revoke" => id})
      assert page.resp_body =~ "Access removed"
      assert page.resp_body =~ "No agent has standing access"
      assert {400, %{"error" => "invalid_grant"}} = use_consent(id)
    end

    test "other users can neither see nor revoke it" do
      id = approved()
      assert sign_in("bob").resp_body =~ "No agent has standing access"

      Store.put_session("bob-session", %{sub: "user-bob", expires_at: now() + 60})
      post_form("/consents", %{"session" => "bob-session", "revoke" => id})
      assert Consents.active?(id)
    end

    test "needs a valid sign-in" do
      id = approved()
      assert post_form("/consents", %{"username" => "alice", "password" => "x"}).status == 401
      assert post_form("/consents", %{"session" => "x", "revoke" => id}).status == 401
      assert Consents.active?(id)
    end
  end

  @tag :tmp_dir
  test "consents survive a restart when a file is configured", %{tmp_dir: dir} do
    path = Path.join(dir, "data/consents.dets")

    restart = fn ->
      :ok = Supervisor.terminate_child(TokenExchange.Supervisor, Consents)
      {:ok, _} = Supervisor.restart_child(TokenExchange.Supervisor, Consents)
    end

    Application.put_env(:token_exchange, :consent_store_path, path)

    on_exit(fn ->
      Application.delete_env(:token_exchange, :consent_store_path)
      restart.()
    end)

    restart.()
    [kept, revoked] = [approved(), approved()]
    :ok = Consents.revoke(revoked, "user-alice")

    # A crash, not a clean stop.
    pid = Process.whereis(Consents)
    ref = Process.monitor(pid)
    Process.exit(pid, :kill)
    assert_receive {:DOWN, ^ref, _, _, _}
    Process.sleep(200)

    assert {200, _} = use_consent(kept)
    assert {400, _} = use_consent(revoked)
    assert Bitwise.band(File.stat!(path).mode, 0o077) == 0
  end

  test "a wrong standing_consent policy stops the boot" do
    good = %{scopes: ["calendar.read"], max_days: 7}
    previous = Application.get_env(:token_exchange, :clients)
    on_exit(fn -> Application.put_env(:token_exchange, :clients, previous) end)

    refused = fn overrides, message ->
      Application.put_env(:token_exchange, :clients, [agent("bad", overrides)])
      assert_raise ArgumentError, message, fn -> Clients.load!() end
    end

    for policy <- [
          %{good | scopes: []},
          %{good | scopes: ["nope"]},
          %{good | max_days: 0},
          %{good | max_days: 366},
          %{good | max_days: "7"}
        ] do
      te = %{allow_delegation: true, standing_consent: policy}
      refused.(%{token_exchange: te}, ~r/standing_consent/)
    end

    te = %{allow_delegation: true, standing_consent: good}
    refused.(%{token_exchange: te, public: true}, ~r/confidential/)
    refused.(%{token_exchange: %{standing_consent: good}}, ~r/allow_delegation/)
  end
end
