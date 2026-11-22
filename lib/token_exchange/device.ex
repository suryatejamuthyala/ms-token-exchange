defmodule TokenExchange.Device do
  @moduledoc """
  Device Authorization Request (RFC 8628 §3.1-3.3) and the user-facing
  verification step. Token polling lives in `TokenExchange.Grants.DeviceCode`.
  """

  alias TokenExchange.{Config, Crypto, OAuthError, Scope, Store}

  # RFC 8628 §6.1: consonants only, no vowels -> avoids accidental words.
  @charset ~c"BCDFGHJKLMNPQRSTVWXZ"

  @grant "urn:ietf:params:oauth:grant-type:device_code"

  @spec authorize(map(), map()) :: {:ok, map()} | {:error, OAuthError.t()}
  def authorize(params, client) do
    with :ok <- check_grant(client),
         {:ok, scopes} <- Scope.resolve(params["scope"], client.scopes, []) do
      device_code = Crypto.random_token(32)
      user_code = generate_user_code()
      ttl = Config.device_code_ttl()
      interval = Config.device_poll_interval()

      Store.put_device(device_code, %{
        client_id: client.client_id,
        user_code: user_code,
        scopes: scopes,
        status: :pending,
        sub: nil,
        auth_time: nil,
        interval: interval,
        last_polled_at: nil,
        expires_at: Store.now() + ttl
      })

      uri = Config.endpoint("/device")

      {:ok,
       %{
         "device_code" => device_code,
         "user_code" => user_code,
         "verification_uri" => uri,
         "verification_uri_complete" => uri <> "?user_code=" <> URI.encode_www_form(user_code),
         "expires_in" => ttl,
         "interval" => interval
       }}
    end
  end

  defp check_grant(client) do
    if @grant in client.grant_types,
      do: :ok,
      else: {:error, OAuthError.unauthorized_client("client may not use the device flow")}
  end

  @doc "Records the user's decision for a user_code."
  @spec decide(String.t(), map() | nil, :approve | :deny) :: :ok | {:error, String.t()}
  def decide(user_code, user, decision) do
    case Store.get_device_by_user_code(normalize(user_code)) do
      {:ok, dc, %{status: :pending} = record} ->
        record =
          case decision do
            :approve -> %{record | status: :approved, sub: user.sub, auth_time: Store.now()}
            :deny -> %{record | status: :denied}
          end

        Store.update_device(dc, record)
        :ok

      {:ok, _dc, _} ->
        {:error, "this code has already been used"}

      {:error, _} ->
        {:error, "invalid or expired code"}
    end
  end

  @doc "Normalises user input: upper-case, strip separators, re-insert dash."
  def normalize(nil), do: ""

  def normalize(code) do
    clean = code |> String.upcase() |> String.replace(~r/[^A-Z]/, "")

    case clean do
      <<a::binary-size(4), b::binary-size(4)>> -> a <> "-" <> b
      other -> other
    end
  end

  defp generate_user_code do
    chars = for _ <- 1..8, do: Enum.random(@charset)
    {a, b} = Enum.split(chars, 4)
    List.to_string(a) <> "-" <> List.to_string(b)
  end
end
