defmodule TokenExchange.Clients do
  @moduledoc """
  Registry of OAuth clients loaded from configuration.

  Client fields:

    * `:client_id` (required)
    * `:client_secret` – required unless `public: true` or `:spiffe_id` is set
    * `:spiffe_id` – SPIFFE ID the client authenticates as with a JWT-SVID; may end
      in `/*` to accept every workload below that path
    * `:public` – public clients (SPA, native, CLI) never authenticate with a secret
    * `:redirect_uris` – exact-match list for the authorization endpoint
    * `:grant_types` – grants this client may use
    * `:scopes` – scopes this client may request
    * `:require_pkce` – force PKCE (always enforced for public clients)
    * `:allowed_audiences` – optional allow-list for the `audience` parameter
    * `:token_exchange` – exchange policy: `:allowed_audiences` (list) and the booleans
      `:allow_impersonation`, `:allow_delegation`, `:require_own_actor` and
      `:require_subject_audience`. See `TokenExchange.Grants.TokenExchange`.
  """

  alias TokenExchange.Spiffe

  @term_key {__MODULE__, :clients}

  def load! do
    clients =
      TokenExchange.Config.get(:clients, [])
      |> Enum.map(&normalize/1)
      |> Map.new(&{&1.client_id, &1})

    :persistent_term.put(@term_key, clients)
    :ok
  end

  defp normalize(client) do
    client = Map.new(client, fn {k, v} -> {to_atom(k), v} end)

    public = Map.get(client, :public, false)

    spiffe_id = Map.get(client, :spiffe_id)

    if spiffe_id && public do
      raise ArgumentError, "public client #{client.client_id} cannot have a spiffe_id"
    end

    if spiffe_id && not Spiffe.ID.valid_pattern?(spiffe_id) do
      raise ArgumentError, "client #{client.client_id} has an invalid spiffe_id"
    end

    if not public and is_nil(spiffe_id) and not is_binary(Map.get(client, :client_secret)) do
      raise ArgumentError,
            "confidential client #{client.client_id} needs a client_secret or a spiffe_id"
    end

    client
    |> Map.put(:public, public)
    |> Map.put_new(:client_secret, nil)
    |> Map.put_new(:spiffe_id, nil)
    |> Map.put_new(:redirect_uris, [])
    |> Map.put_new(:grant_types, [])
    |> Map.put_new(:scopes, [])
    |> Map.put_new(:allowed_audiences, nil)
    |> Map.update(:require_pkce, public, &(&1 || public))
    |> Map.update(:token_exchange, %{}, &exchange_policy!(&1, client.client_id))
  end

  # A mistyped value must not silently leave a restriction off.
  defp exchange_policy!(policy, client_id) do
    policy = Map.new(policy || %{}, fn {k, v} -> {to_atom(k), v} end)

    for key <- [:require_own_actor, :require_subject_audience],
        not is_boolean(Map.get(policy, key, false)) do
      raise ArgumentError, "client #{client_id}: token_exchange.#{key} must be true or false"
    end

    policy
  end

  defp to_atom(k) when is_atom(k), do: k
  defp to_atom(k) when is_binary(k), do: String.to_atom(k)

  @spec get(String.t() | nil) :: {:ok, map()} | :error
  def get(nil), do: :error
  def get(client_id), do: :persistent_term.get(@term_key, %{}) |> Map.fetch(client_id)

  def all, do: :persistent_term.get(@term_key, %{}) |> Map.values()

  def grant_allowed?(client, grant_type), do: grant_type in client.grant_types

  def redirect_uri_valid?(client, uri), do: is_binary(uri) and uri in client.redirect_uris
end
