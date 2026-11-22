defmodule TokenExchange.PKCE do
  @moduledoc """
  Proof Key for Code Exchange (RFC 7636).

      verifier  = high-entropy random string, 43..128 chars of [A-Z a-z 0-9 - . _ ~]
      challenge = BASE64URL(SHA256(verifier))   # method "S256"
      challenge = verifier                      # method "plain" (discouraged)
  """

  alias TokenExchange.Crypto

  @pattern ~r/\A[A-Za-z0-9\-._~]{43,128}\z/

  @doc "Validates a code_challenge / method pair sent to the authorization endpoint."
  @spec validate_challenge(String.t() | nil, String.t() | nil) ::
          {:ok, String.t() | nil, String.t() | nil} | {:error, String.t()}
  def validate_challenge(nil, _method), do: {:ok, nil, nil}
  def validate_challenge("", _method), do: {:ok, nil, nil}

  def validate_challenge(challenge, method) do
    method = method || "plain"

    cond do
      method not in TokenExchange.Config.pkce_methods() ->
        {:error, "unsupported code_challenge_method #{inspect(method)}"}

      not Regex.match?(@pattern, challenge) ->
        {:error, "code_challenge must be 43-128 characters of [A-Za-z0-9-._~]"}

      true ->
        {:ok, challenge, method}
    end
  end

  @doc "Checks a `code_verifier` against the stored challenge."
  @spec verify(String.t() | nil, String.t() | nil, String.t() | nil) :: :ok | {:error, String.t()}
  def verify(nil = _challenge, nil = _verifier, _method), do: :ok

  def verify(nil, _verifier, _method),
    do: {:error, "code_verifier sent but no code_challenge was registered"}

  def verify(_challenge, nil, _method), do: {:error, "code_verifier is required"}

  def verify(challenge, verifier, method) do
    cond do
      not Regex.match?(@pattern, verifier) -> {:error, "malformed code_verifier"}
      Crypto.secure_compare(challenge(verifier, method), challenge) -> :ok
      true -> {:error, "code_verifier does not match code_challenge"}
    end
  end

  @doc "Derives a challenge from a verifier."
  def challenge(verifier, "S256"), do: verifier |> Crypto.sha256() |> Crypto.b64url()
  def challenge(verifier, "plain"), do: verifier

  @doc "Generates a random verifier (handy for clients and tests)."
  def generate_verifier, do: Crypto.random_token(48)
end
