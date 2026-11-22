defmodule TokenExchange.Grants.DeviceCode do
  @moduledoc """
  Device Authorization Grant (RFC 8628) – polling half.

  The device first calls `POST /oauth2/device_authorization` (see
  `TokenExchange.Device`), shows the `user_code` to the user, then polls this
  grant until the user approves or denies at `/device`.

  Polling errors (RFC 8628 §3.5): `authorization_pending`, `slow_down`,
  `access_denied`, `expired_token`.
  """

  @behaviour TokenExchange.Grants.Grant

  alias TokenExchange.{Config, OAuthError, Store, Tokens, Users}

  @impl true
  def grant_type, do: "urn:ietf:params:oauth:grant-type:device_code"

  @impl true
  def handle(params, client) do
    device_code = params["device_code"]

    with {:ok, record} <- fetch(device_code),
         :ok <- check_client(record, client) do
      poll(device_code, record, client)
    end
  end

  defp fetch(nil), do: {:error, OAuthError.invalid_request("device_code is required")}

  defp fetch(device_code) do
    case Store.get_device(device_code) do
      {:ok, record} -> {:ok, record}
      {:error, :expired} -> {:error, OAuthError.new("expired_token", "device code expired")}
      {:error, :not_found} -> {:error, OAuthError.invalid_grant("invalid device code")}
    end
  end

  defp check_client(%{client_id: id}, %{client_id: id}), do: :ok

  defp check_client(_, _),
    do: {:error, OAuthError.invalid_grant("device code was issued to another client")}

  defp poll(device_code, %{status: :pending} = record, _client) do
    now = Store.now()
    interval = record.interval

    if record.last_polled_at && now - record.last_polled_at < interval do
      # RFC 8628 §3.5: increase the interval by 5 seconds on slow_down.
      Store.update_device(device_code, %{record | last_polled_at: now, interval: interval + 5})
      {:error, OAuthError.new("slow_down", "polling too frequently")}
    else
      Store.update_device(device_code, %{record | last_polled_at: now})

      {:error,
       OAuthError.new("authorization_pending", "user has not yet completed authorization")}
    end
  end

  defp poll(device_code, %{status: :denied}, _client) do
    Store.delete_device(device_code)
    {:error, OAuthError.access_denied("user denied the request")}
  end

  defp poll(
         device_code,
         %{status: :approved, sub: sub, scopes: scopes, auth_time: auth_time},
         client
       ) do
    Store.delete_device(device_code)
    {:ok, user} = Users.get(sub)

    attrs = %{sub: sub, client_id: client.client_id, scopes: scopes}
    refresh = "refresh_token" in client.grant_types and "offline_access" in scopes
    {:ok, Tokens.token_response(attrs, refresh: refresh, user: user, auth_time: auth_time)}
  end

  @doc false
  def default_interval, do: Config.device_poll_interval()
end
