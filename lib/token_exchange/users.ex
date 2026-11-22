defmodule TokenExchange.Users do
  @moduledoc """
  Minimal user directory backed by configuration (demo / local dev).

  Replace `authenticate/2` and `get/1` with your identity store (LDAP, DB,
  upstream IdP) in real deployments.
  """

  alias TokenExchange.Crypto

  @term_key {__MODULE__, :users}

  def load! do
    users =
      TokenExchange.Config.get(:users, [])
      |> Enum.map(fn user ->
        user = Map.new(user)
        {password, user} = Map.pop(user, :password)
        Map.put(user, :password_hash, Crypto.hash_password(password))
      end)

    :persistent_term.put(@term_key, users)
    :ok
  end

  defp users, do: :persistent_term.get(@term_key, [])

  @spec authenticate(String.t() | nil, String.t() | nil) :: {:ok, map()} | :error
  def authenticate(username, password) do
    user = Enum.find(users(), &(&1.username == username))
    hash = user && user.password_hash

    if Crypto.verify_password(password, hash), do: {:ok, public(user)}, else: :error
  end

  @spec get(String.t()) :: {:ok, map()} | :error
  def get(sub) do
    case Enum.find(users(), &(&1.sub == sub)) do
      nil -> :error
      user -> {:ok, public(user)}
    end
  end

  defp public(user), do: Map.delete(user, :password_hash)

  @doc "OIDC standard claims for the granted scopes."
  def claims(user, scopes) do
    base = %{"sub" => user.sub}

    base
    |> maybe_put("profile" in scopes, %{
      "name" => user[:name],
      "preferred_username" => user.username
    })
    |> maybe_put("email" in scopes, %{"email" => user[:email], "email_verified" => true})
  end

  defp maybe_put(map, true, extra), do: Map.merge(map, extra)
  defp maybe_put(map, false, _), do: map
end
