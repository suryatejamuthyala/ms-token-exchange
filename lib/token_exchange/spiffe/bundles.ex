defmodule TokenExchange.Spiffe.Bundles do
  @moduledoc """
  Trust bundles (the public JWT-SVID signing keys) of every configured SPIFFE
  trust domain.

  Each entry in the `:spiffe_trust_domains` config names a `trust_domain` and
  one source for its bundle:

    * `bundle_endpoint` – an `https://` SPIFFE bundle endpoint (`https_web`
      profile), authenticated with the operating system's CA certificates
    * `bundle_path` – a file in SPIFFE bundle (JWKS) format
    * `bundle` – the bundle itself, inline

  Endpoints and files are re-read periodically, at the bundle's own
  `spiffe_refresh_hint` when it has one, so key rotation needs no restart. If a
  refresh fails, the last good bundle stays in use and the failure is logged.

  Bundles are only ever looked up by trust domain. That is what stops one trust
  domain from vouching for identities in another.
  """

  use GenServer
  require Logger

  alias TokenExchange.{Config, Spiffe}

  @table :te_spiffe_bundles
  @default_refresh_s 300
  @min_refresh_s 10
  @max_refresh_s 3600
  @retry_s 30
  @http_timeout_ms 5_000

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc "JWT-SVID verification keys for a trust domain."
  @spec jwt_keys(String.t()) :: {:ok, [JOSE.JWK.t()]} | {:error, String.t()}
  def jwt_keys(trust_domain) do
    case :ets.lookup(@table, trust_domain) do
      [{_, keys}] -> {:ok, keys}
      [] -> {:error, "no trust bundle for SPIFFE trust domain #{trust_domain}"}
    end
  end

  @doc "Re-reads the configuration and every bundle now."
  @spec reload() :: :ok
  def reload, do: GenServer.call(__MODULE__, :reload, 60_000)

  # -- server ----------------------------------------------------------------

  @impl true
  def init(_opts) do
    :ets.new(@table, [:named_table, :protected, :set, read_concurrency: true])
    # Misconfiguration stops the boot; an unreachable endpoint does not.
    {:ok, %{sources: sources!(), timers: %{}}, {:continue, :load}}
  end

  @impl true
  def handle_continue(:load, state), do: {:noreply, load_all(state)}

  @impl true
  def handle_call(:reload, _from, state) do
    sources = sources!()
    Enum.each(state.timers, fn {_, timer} -> Process.cancel_timer(timer) end)
    for {td, _} <- :ets.tab2list(@table), not is_map_key(sources, td), do: :ets.delete(@table, td)
    {:reply, :ok, load_all(%{sources: sources, timers: %{}})}
  end

  @impl true
  def handle_info({:refresh, trust_domain}, state) do
    case state.sources do
      %{^trust_domain => _} -> {:noreply, load(trust_domain, state)}
      _ -> {:noreply, state}
    end
  end

  def handle_info(_, state), do: {:noreply, state}

  defp load_all(state), do: state.sources |> Map.keys() |> Enum.reduce(state, &load/2)

  defp load(trust_domain, state) do
    source = Map.fetch!(state.sources, trust_domain)

    next =
      with {:ok, document} <- read(source),
           {:ok, keys, hint} <- parse(document) do
        if keys == [],
          do: Logger.warning("SPIFFE bundle for #{trust_domain} contains no jwt-svid keys")

        :ets.insert(@table, {trust_domain, keys})
        hint
      else
        {:error, reason} ->
          Logger.warning("could not load SPIFFE bundle for #{trust_domain}: #{reason}")
          @retry_s
      end

    case source do
      {:inline, _} ->
        state

      _ ->
        timer = Process.send_after(self(), {:refresh, trust_domain}, next * 1000)
        put_in(state.timers[trust_domain], timer)
    end
  end

  # -- configuration ---------------------------------------------------------

  defp sources! do
    entries = Enum.map(Config.spiffe_trust_domains(), &source!/1)
    sources = Map.new(entries)

    if map_size(sources) != length(entries),
      do: raise(ArgumentError, "a SPIFFE trust domain is configured more than once")

    sources
  end

  defp source!(entry) do
    td = field(entry, :trust_domain)

    unless Spiffe.ID.valid_trust_domain?(td),
      do: raise(ArgumentError, "invalid SPIFFE trust_domain #{inspect(td)}")

    given =
      for key <- [:bundle_endpoint, :bundle_path, :bundle], value = field(entry, key) do
        {key, value}
      end

    case given do
      [bundle_endpoint: "https://" <> _ = url] ->
        {td, {:endpoint, url}}

      [bundle_endpoint: _] ->
        raise ArgumentError, "SPIFFE bundle_endpoint for #{td} must be an https:// URL"

      [bundle_path: path] ->
        {td, {:path, path}}

      [bundle: bundle] ->
        {td, {:inline, bundle}}

      _ ->
        raise ArgumentError,
              "SPIFFE trust domain #{td} needs exactly one of bundle_endpoint, bundle_path, bundle"
    end
  end

  defp field(entry, key), do: entry[key] || entry[Atom.to_string(key)]

  # -- sources ---------------------------------------------------------------

  defp read({:inline, bundle}), do: {:ok, bundle}

  defp read({:path, path}) do
    case File.read(path) do
      {:ok, body} -> decode(body)
      {:error, reason} -> {:error, "#{path}: #{:file.format_error(reason)}"}
    end
  end

  defp read({:endpoint, url}) do
    http_opts = [
      timeout: @http_timeout_ms,
      connect_timeout: @http_timeout_ms,
      autoredirect: false,
      ssl: [
        verify: :verify_peer,
        cacerts: :public_key.cacerts_get(),
        depth: 5,
        customize_hostname_check: [match_fun: :public_key.pkix_verify_hostname_match_fun(:https)]
      ]
    ]

    case :httpc.request(:get, {String.to_charlist(url), []}, http_opts, body_format: :binary) do
      {:ok, {{_, 200, _}, _headers, body}} -> decode(body)
      {:ok, {{_, status, _}, _headers, _body}} -> {:error, "#{url} returned HTTP #{status}"}
      {:error, reason} -> {:error, "#{url}: #{inspect(reason)}"}
    end
  rescue
    # cacerts_get/0 raises when the system has no CA store.
    e -> {:error, "#{url}: #{Exception.message(e)}"}
  end

  defp decode(body) do
    case Jason.decode(body) do
      {:ok, document} -> {:ok, document}
      {:error, _} -> {:error, "bundle is not valid JSON"}
    end
  end

  # -- parsing ---------------------------------------------------------------

  defp parse(%{"keys" => keys} = bundle) when is_list(keys),
    do: {:ok, Enum.flat_map(keys, &jwt_key/1), refresh_seconds(bundle["spiffe_refresh_hint"])}

  defp parse(_), do: {:error, "bundle has no keys array"}

  # Bundles also carry x509-svid authorities. Only keys marked for JWT-SVIDs
  # may verify JWT-SVIDs, and each needs a kid.
  defp jwt_key(%{"use" => "jwt-svid", "kid" => kid, "kty" => kty} = key)
       when is_binary(kid) and kty in ["RSA", "EC"] do
    [JOSE.JWK.from_map(key)]
  rescue
    _ -> []
  end

  defp jwt_key(_), do: []

  defp refresh_seconds(hint) when is_integer(hint) and hint > 0,
    do: hint |> max(@min_refresh_s) |> min(@max_refresh_s)

  defp refresh_seconds(_), do: @default_refresh_s
end
