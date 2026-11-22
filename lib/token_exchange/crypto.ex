defmodule TokenExchange.Crypto do
  @moduledoc "Small crypto helpers."

  @doc "URL-safe, unpadded random token with `bytes` bytes of entropy."
  @spec random_token(pos_integer()) :: String.t()
  def random_token(bytes \\ 32), do: :crypto.strong_rand_bytes(bytes) |> b64url()

  def b64url(bin), do: Base.url_encode64(bin, padding: false)

  def sha256(data), do: :crypto.hash(:sha256, data)

  @doc "Constant-time string comparison."
  def secure_compare(a, b) when is_binary(a) and is_binary(b),
    do: Plug.Crypto.secure_compare(a, b)

  def secure_compare(_, _), do: false

  @doc "PBKDF2-SHA256 password hash: `{salt, hash}`."
  def hash_password(password, salt \\ :crypto.strong_rand_bytes(16)) do
    {salt, :crypto.pbkdf2_hmac(:sha256, password, salt, 100_000, 32)}
  end

  def verify_password(password, {salt, hash}) when is_binary(password) do
    {_, candidate} = hash_password(password, salt)
    Plug.Crypto.secure_compare(candidate, hash)
  end

  def verify_password(_, _) do
    # Burn similar CPU time to avoid user-enumeration timing differences.
    hash_password("dummy")
    false
  end
end
