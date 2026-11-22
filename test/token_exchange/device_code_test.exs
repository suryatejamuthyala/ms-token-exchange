defmodule TokenExchange.DeviceCodeTest do
  use TokenExchange.ConnCase

  @grant "urn:ietf:params:oauth:grant-type:device_code"

  defp start_device(scope \\ "openid profile offline_access") do
    conn =
      post_form("/oauth2/device_authorization", %{"client_id" => "cli-client", "scope" => scope})

    assert conn.status == 200
    Jason.decode!(conn.resp_body)
  end

  defp poll(device_code),
    do:
      token(%{"grant_type" => @grant, "device_code" => device_code, "client_id" => "cli-client"})

  defp decide(user_code, action) do
    post_form("/device", %{
      "user_code" => user_code,
      "username" => "bob",
      "password" => "password123",
      "action" => action
    })
  end

  test "device authorization response shape" do
    resp = start_device()
    assert resp["device_code"]
    assert resp["user_code"] =~ ~r/^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/
    assert resp["verification_uri"] == "http://localhost:4000/device"
    assert resp["verification_uri_complete"] =~ "user_code="
    assert resp["expires_in"] > 0
  end

  test "pending -> approved -> tokens" do
    resp = start_device()
    assert {400, %{"error" => "authorization_pending"}} = poll(resp["device_code"])

    # user types the code in lower case without the dash
    typed = resp["user_code"] |> String.replace("-", "") |> String.downcase()
    conn = decide(typed, "approve")
    assert conn.status == 200
    assert conn.resp_body =~ "Device connected"

    {200, body} = poll(resp["device_code"])
    assert claims(body["access_token"])["sub"] == "user-bob"
    assert body["refresh_token"]
    assert body["id_token"]

    # the device code is consumed
    assert {400, %{"error" => "invalid_grant"}} = poll(resp["device_code"])
  end

  test "denied" do
    resp = start_device()
    decide(resp["user_code"], "deny")
    assert {400, %{"error" => "access_denied"}} = poll(resp["device_code"])
  end

  test "slow_down when polling faster than the interval" do
    resp = start_device()
    {:ok, record} = TokenExchange.Store.get_device(resp["device_code"])
    TokenExchange.Store.update_device(resp["device_code"], %{record | interval: 5})

    assert {400, %{"error" => "authorization_pending"}} = poll(resp["device_code"])
    assert {400, %{"error" => "slow_down"}} = poll(resp["device_code"])
    {:ok, record} = TokenExchange.Store.get_device(resp["device_code"])
    assert record.interval == 10
  end

  test "expired device code" do
    resp = start_device()
    {:ok, record} = TokenExchange.Store.get_device(resp["device_code"])
    TokenExchange.Store.update_device(resp["device_code"], %{record | expires_at: now() - 1})
    assert {400, %{"error" => "expired_token"}} = poll(resp["device_code"])
  end

  test "invalid user code on the verification page" do
    conn = decide("BBBB-BBBB", "approve")
    assert conn.status == 400
    assert conn.resp_body =~ "invalid or expired code"
  end

  test "code cannot be approved twice" do
    resp = start_device()
    assert decide(resp["user_code"], "approve").status == 200
    assert decide(resp["user_code"], "approve").status == 400
  end

  test "verification page prefills user_code" do
    conn = get_path("/device?user_code=ABCD-EFGH")
    assert conn.status == 200
    assert conn.resp_body =~ "ABCD-EFGH"
  end

  test "clients without the device grant are refused" do
    conn = post_form("/oauth2/device_authorization", %{"client_id" => "spa-client"})
    assert conn.status == 400
    assert %{"error" => "unauthorized_client"} = Jason.decode!(conn.resp_body)
  end
end
