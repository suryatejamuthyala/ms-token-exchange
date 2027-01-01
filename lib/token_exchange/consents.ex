defmodule TokenExchange.Consents do
  @moduledoc """
  Standing consents: permission for one agent to act for one user while the user
  is away, such as a briefing that runs every morning.

  An agent asks for a consent, the user approves it once on `/consent/:id`, and
  the agent then exchanges the consent for short-lived access tokens (see
  `TokenExchange.Grants.TokenExchange`). Each consent is limited to one client,
  one user, fixed scopes and audiences, and an end date that is never extended.
  The user can see and revoke consents on `/consents`.

  A consent ID is not a secret. It only works for the client that asked for it,
  after that client has authenticated.

  Consents are written to the file in `:consent_store_path`, so that they survive
  a restart. Without it they are kept in memory only. Like `TokenExchange.Store`,
  this is for a single node.
  """

  use GenServer
  require Logger

  alias TokenExchange.{Clients, Config, Crypto, OAuthError, Scope, Users}

  @table :te_consents
  @dets :te_consents_file
  @pending_ttl 600
  @sweep_ms 60_000
  @max_purpose 200
  @day 86_400

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  # -- agent side --------------------------------------------------------------

  @doc """
  Records a request from an authenticated client. The user named in `login_hint`
  is the only one who can approve it, so that an agent can't end up with another
  person's data because a link was forwarded.
  """
  @spec request(map(), map()) :: {:ok, map()} | {:error, OAuthError.t()}
  def request(params, client) do
    with {:ok, policy} <- policy(client),
         {:ok, username} <- text(params, "login_hint", 200),
         {:ok, purpose} <- text(params, "purpose", @max_purpose),
         {:ok, scopes} <- scopes(params["scope"], policy),
         {:ok, aud} <- audiences(params, client),
         {:ok, days} <- days(params["days"], policy) do
      now = now()

      consent = %{
        id: Crypto.random_token(24),
        client_id: client.client_id,
        username: username,
        sub: nil,
        scopes: scopes,
        aud: aud,
        purpose: purpose,
        days: days,
        status: :pending,
        created_at: now,
        expires_at: now + @pending_ttl,
        last_used_at: nil
      }

      :ok = GenServer.call(__MODULE__, {:put, consent})

      {:ok,
       %{
         "consent_id" => consent.id,
         "consent_uri" => Config.endpoint("/consent/" <> consent.id),
         "expires_in" => @pending_ttl
       }}
    end
  end

  @doc "The approved consent behind `id`, if `client` may use it now."
  @spec fetch_for(term(), map()) :: {:ok, map()} | {:error, OAuthError.t()}
  def fetch_for(id, %{client_id: client_id} = client) do
    with {:ok, %{client_id: ^client_id} = consent} <- get(id),
         {:ok, policy} <- policy(client) do
      case consent.status do
        :approved ->
          {:ok, %{consent | scopes: Enum.filter(consent.scopes, &(&1 in policy.scopes))}}

        :pending ->
          {:error, OAuthError.new("authorization_pending", "the user has not decided yet")}

        :denied ->
          {:error, OAuthError.access_denied("the user denied the request")}
      end
    else
      {:error, %OAuthError{} = e} -> {:error, e}
      # The same answer for unknown, expired, revoked and other clients' consents.
      _ -> {:error, OAuthError.invalid_grant("consent is unknown, expired or revoked")}
    end
  end

  @doc "True while the consent is approved and has not expired or been revoked."
  def active?(id), do: match?({:ok, %{status: :approved}}, get(id))

  @doc "Notes that the consent was used, for the user's overview."
  def touch(id), do: GenServer.cast(__MODULE__, {:touch, id, now()})

  # -- user side ---------------------------------------------------------------

  @spec get(term()) :: {:ok, map()} | :error
  def get(id) when is_binary(id) do
    case :ets.lookup(@table, id) do
      [{_, %{expires_at: exp} = consent}] -> if exp > now(), do: {:ok, consent}, else: :error
      [] -> :error
    end
  end

  def get(_), do: :error

  @doc "Records the decision of a user who has just signed in."
  @spec decide(String.t(), map(), :approve | :deny) :: :ok | {:error, String.t()}
  def decide(id, user, decision), do: GenServer.call(__MODULE__, {:decide, id, user, decision})

  @doc "The user's active consents, newest first."
  def list(sub) do
    now = now()

    for(
      {_, %{sub: ^sub, status: :approved} = c} <- :ets.tab2list(@table),
      c.expires_at > now,
      do: c
    )
    |> Enum.sort_by(& &1.created_at, :desc)
  end

  @doc "Revokes one of the user's own consents."
  @spec revoke(String.t(), String.t()) :: :ok | :error
  def revoke(id, sub), do: GenServer.call(__MODULE__, {:revoke, id, sub})

  @doc "Deletes everything (tests only)."
  def reset!, do: GenServer.call(__MODULE__, :reset)

  # -- request validation --------------------------------------------------------

  defp policy(%{public: false, token_exchange: %{standing_consent: %{} = policy}}),
    do: {:ok, policy}

  defp policy(_),
    do: {:error, OAuthError.unauthorized_client("client may not use standing consent")}

  defp text(params, name, max) do
    value = params[name]

    cond do
      not is_binary(value) or String.trim(value) == "" ->
        {:error, OAuthError.invalid_request("#{name} is required")}

      not String.valid?(value) or String.length(value) > max ->
        {:error, OAuthError.invalid_request("#{name} is longer than #{max} characters")}

      true ->
        {:ok, String.trim(value)}
    end
  end

  # Never a default: the user must be asked for exactly what the agent wants.
  defp scopes(requested, policy) do
    case Scope.resolve(requested, policy.scopes, []) do
      {:ok, []} -> {:error, OAuthError.invalid_scope("scope is required")}
      result -> result
    end
  end

  defp audiences(params, client) do
    requested = params["audience"] |> List.wrap() |> Enum.flat_map(&Scope.parse/1) |> Enum.uniq()
    allowed = client.token_exchange[:allowed_audiences]

    cond do
      requested == [] ->
        {:error, OAuthError.invalid_target("audience is required")}

      is_list(allowed) and requested -- allowed != [] ->
        {:error, OAuthError.invalid_target("requested audience is not allowed for this client")}

      true ->
        {:ok, requested}
    end
  end

  defp days(nil, policy), do: {:ok, policy.max_days}

  defp days(value, %{max_days: max}) do
    case Integer.parse(to_string(value)) do
      {n, ""} when n >= 1 and n <= max -> {:ok, n}
      _ -> {:error, OAuthError.invalid_request("days must be between 1 and #{max}")}
    end
  end

  # -- server ------------------------------------------------------------------

  @impl true
  def init(_opts) do
    Process.flag(:trap_exit, true)
    :ets.new(@table, [:named_table, :protected, :set, read_concurrency: true])
    schedule_sweep()
    {:ok, %{file?: open_file(Config.consent_store_path())}}
  end

  defp open_file(nil) do
    if Enum.any?(Clients.all(), &match?({:ok, _}, policy(&1))) do
      Logger.warning("CONSENT_STORE_PATH is not set - standing consents are lost on restart")
    end

    false
  end

  defp open_file(path) do
    File.mkdir_p!(Path.dirname(path))

    case :dets.open_file(@dets, file: String.to_charlist(path), type: :set) do
      {:ok, _} ->
        File.chmod!(path, 0o600)
        :ets.insert(@table, :dets.match_object(@dets, :_))
        true

      {:error, reason} ->
        raise "could not open consent store #{path}: #{inspect(reason)}"
    end
  end

  @impl true
  def handle_call({:put, consent}, _from, state), do: {:reply, save(consent, state), state}

  def handle_call({:decide, id, user, decision}, _from, state) do
    case get(id) do
      {:ok, %{status: :pending, username: username}} when username != user.username ->
        {:reply, {:error, "This request is for another user."}, state}

      {:ok, %{status: :pending} = consent} ->
        decided =
          case decision do
            :approve ->
              %{
                consent
                | status: :approved,
                  sub: user.sub,
                  expires_at: now() + consent.days * @day
              }

            :deny ->
              %{consent | status: :denied, sub: user.sub}
          end

        :ok = save(decided, state)
        log(decided.status, decided)
        {:reply, :ok, state}

      _ ->
        {:reply, {:error, "This request has expired or was already answered."}, state}
    end
  end

  def handle_call({:revoke, id, sub}, _from, state) do
    case get(id) do
      {:ok, %{sub: ^sub, status: :approved} = consent} ->
        delete(id, state)
        log(:revoked, consent)
        {:reply, :ok, state}

      _ ->
        {:reply, :error, state}
    end
  end

  def handle_call(:reset, _from, state) do
    for {id, _} <- :ets.tab2list(@table), do: delete(id, state)
    {:reply, :ok, state}
  end

  @impl true
  def handle_cast({:touch, id, at}, state) do
    with {:ok, %{status: :approved} = consent} <- get(id) do
      save(%{consent | last_used_at: at}, state)
      log(:used, consent)
    end

    {:noreply, state}
  end

  @impl true
  def handle_info(:sweep, state) do
    now = now()
    for {id, %{expires_at: exp}} <- :ets.tab2list(@table), exp <= now, do: delete(id, state)
    schedule_sweep()
    {:noreply, state}
  end

  def handle_info(_, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, %{file?: true}), do: :dets.close(@dets)
  def terminate(_reason, _state), do: :ok

  # The file is written first: a decision the user sees must survive a crash.
  defp save(consent, state) do
    if state.file? do
      :ok = :dets.insert(@dets, {consent.id, consent})
      :ok = :dets.sync(@dets)
    end

    :ets.insert(@table, {consent.id, consent})
    :ok
  end

  defp delete(id, state) do
    if state.file? do
      :ok = :dets.delete(@dets, id)
      :ok = :dets.sync(@dets)
    end

    :ets.delete(@table, id)
  end

  defp log(event, consent) do
    Logger.info(
      "consent #{event} id=#{consent.id} client=#{consent.client_id} sub=#{consent.sub}"
    )
  end

  defp schedule_sweep, do: Process.send_after(self(), :sweep, @sweep_ms)
  defp now, do: System.system_time(:second)

  @doc "True if the consent's user still exists."
  def user_exists?(%{sub: sub}), do: match?({:ok, _}, Users.get(sub))
end
