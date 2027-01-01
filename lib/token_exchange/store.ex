defmodule TokenExchange.Store do
  @moduledoc """
  In-memory (ETS) storage for short-lived grant artefacts:

    * authorization codes
    * refresh tokens (grouped into rotation *families*)
    * device authorization requests (by device_code and user_code)
    * revoked access-token `jti`s (deny-list until their `exp`)
    * short sign-in sessions for the `/consents` page

  The GenServer owns the tables and periodically purges expired entries.
  Tables are `:public` so reads/writes happen in the caller's process.

  This store is node-local. To run several replicas, swap this module for a
  shared backend (Postgres, Redis, Mnesia) exposing the same functions.
  """

  use GenServer

  @tables [:te_codes, :te_refresh, :te_device, :te_user_codes, :te_revoked, :te_sessions]
  @sweep_ms 30_000

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @impl true
  def init(_opts) do
    for t <- @tables, do: :ets.new(t, [:named_table, :public, :set, read_concurrency: true])
    schedule_sweep()
    {:ok, %{}}
  end

  @impl true
  def handle_info(:sweep, state) do
    sweep()
    schedule_sweep()
    {:noreply, state}
  end

  defp schedule_sweep, do: Process.send_after(self(), :sweep, @sweep_ms)

  @doc "Removes every expired record. Called periodically; public for tests."
  def sweep do
    now = now()

    for t <- @tables do
      :ets.select_delete(t, [{{:_, %{expires_at: :"$1"}}, [{:<, :"$1", now}], [true]}])
    end

    :ok
  end

  @doc "Deletes everything (tests only)."
  def reset!, do: Enum.each(@tables, &:ets.delete_all_objects/1)

  def now, do: System.system_time(:second)

  # -- authorization codes ---------------------------------------------------

  def put_code(code, record), do: insert(:te_codes, code, record)
  def get_code(code), do: lookup(:te_codes, code)
  def update_code(code, record), do: :ets.insert(:te_codes, {code, record})

  # -- refresh tokens --------------------------------------------------------

  def put_refresh(token, record), do: insert(:te_refresh, token, record)
  def get_refresh(token), do: lookup(:te_refresh, token)
  def update_refresh(token, record), do: :ets.insert(:te_refresh, {token, record})

  @doc "Revokes every refresh token belonging to a rotation family."
  def revoke_family(family_id) do
    :ets.select_delete(:te_refresh, [
      {{:_, %{family_id: :"$1"}}, [{:==, :"$1", family_id}], [true]}
    ])

    :ok
  end

  # -- device codes ----------------------------------------------------------

  def put_device(device_code, %{user_code: user_code} = record) do
    insert(:te_device, device_code, record)
    insert(:te_user_codes, user_code, %{device_code: device_code, expires_at: record.expires_at})
  end

  def get_device(device_code), do: lookup(:te_device, device_code)
  def update_device(device_code, record), do: :ets.insert(:te_device, {device_code, record})

  def get_device_by_user_code(user_code) do
    with {:ok, %{device_code: dc}} <- lookup(:te_user_codes, user_code),
         {:ok, record} <- get_device(dc) do
      {:ok, dc, record}
    end
  end

  def delete_device(device_code) do
    case :ets.take(:te_device, device_code) do
      [{_, %{user_code: uc}}] -> :ets.delete(:te_user_codes, uc)
      _ -> :ok
    end

    :ok
  end

  # -- access-token deny list -----------------------------------------------

  def revoke_jti(jti, exp), do: insert(:te_revoked, jti, %{expires_at: exp})
  def revoked_jti?(jti), do: match?({:ok, _}, lookup(:te_revoked, jti))

  # -- /consents sessions ----------------------------------------------------

  def put_session(token, record), do: insert(:te_sessions, token, record)
  def get_session(token), do: lookup(:te_sessions, token)

  # -- internals -------------------------------------------------------------

  defp insert(table, key, record) do
    :ets.insert(table, {key, record})
    :ok
  end

  defp lookup(table, key) do
    case :ets.lookup(table, key) do
      [{^key, %{expires_at: exp} = record}] ->
        if exp >= now(), do: {:ok, record}, else: {:error, :expired}

      [] ->
        {:error, :not_found}
    end
  end
end
