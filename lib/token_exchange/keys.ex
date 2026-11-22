defmodule TokenExchange.Keys do
  @moduledoc """
  Holds the RSA signing key used for every JWT this server issues.

  The key is loaded from `:signing_key_path` (PEM) or, when unset, generated
  at boot. It is cached in `:persistent_term` for lock-free reads.
  """

  require Logger

  @term_key {__MODULE__, :signing_key}

  @spec init!() :: :ok
  def init! do
    jwk =
      case TokenExchange.Config.get(:signing_key_path) do
        nil ->
          Logger.warning("No SIGNING_KEY_PATH configured - generating an ephemeral RSA key")
          JOSE.JWK.generate_key({:rsa, 2048})

        path ->
          path |> File.read!() |> JOSE.JWK.from_pem()
      end

    kid = JOSE.JWK.thumbprint(jwk)
    jwk = JOSE.JWK.merge(jwk, %{"kid" => kid, "use" => "sig", "alg" => "RS256"})
    :persistent_term.put(@term_key, {jwk, kid})
    :ok
  end

  @doc "Private signing key."
  def signing_key, do: :persistent_term.get(@term_key) |> elem(0)

  @doc "Key id (RFC 7638 thumbprint)."
  def kid, do: :persistent_term.get(@term_key) |> elem(1)

  @doc "Public key as a JWK map."
  def public_jwk do
    {_, map} = signing_key() |> JOSE.JWK.to_public() |> JOSE.JWK.to_map()
    map
  end

  @doc "JSON Web Key Set served at `/.well-known/jwks.json`."
  def jwks, do: %{"keys" => [public_jwk()]}
end
