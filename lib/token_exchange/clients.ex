defmodule TokenExchange.Clients do
  @moduledoc """
  Registry of OAuth clients loaded from configuration.

  Client fields:

    * `:client_id` (required)
    * `:client_secret` – required unless `public: true`
    * `:public` – public clients (SPA, native, CLI) never authenticate with a secret
    * `:redirect_uris` – exact-match list for the authorization endpoint
    * `:grant_types` – grants this client may use
    * `:scopes` – scopes this client may request
    * `:require_pkce` – force PKCE (always enforced for public clients)
    * `:allowed_audiences` – optional allow-list for the `audience` parameter
    * `:token_exchange` – `%{allowed_audiences: [...], allow_impersonation: bool, allow_delegation: bool}`
  """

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

    if not public and not is_binary(Map.get(client, :client_secret)) do
      raise ArgumentError, "confidential client #{client.client_id} needs a client_secret"
    end

    client
    |> Map.put(:public, public)
    |> Map.put_new(:redirect_uris, [])
    |> Map.put_new(:grant_types, [])
    |> Map.put_new(:scopes, [])
    |> Map.put_new(:allowed_audiences, nil)
    |> Map.update(:require_pkce, public, &(&1 || public))
    |> Map.update(:token_exchange, %{}, fn te ->
      Map.new(te || %{}, fn {k, v} -> {to_atom(k), v} end)
    end)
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
