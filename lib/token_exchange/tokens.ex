defmodule TokenExchange.Tokens do
  @moduledoc """
  Issues and verifies tokens.

    * Access tokens and ID tokens are RS256-signed JWTs (RFC 9068 profile,
      `typ: at+jwt` for access tokens).
    * Refresh tokens are opaque, high-entropy strings stored server side and
      organised into rotation families (reuse of a rotated token revokes the
      whole family).
  """

  alias TokenExchange.{Config, Consents, Crypto, Keys, Scope, Store}

  @type claims :: %{optional(String.t()) => term()}

  # ---------------------------------------------------------------------------
  # Issuing
  # ---------------------------------------------------------------------------

  @doc """
  Mints a signed access token.

  `attrs` keys: `:sub` (required), `:client_id` (required), `:scopes`,
  `:aud` (string or list; defaults to the client id), `:act` (RFC 8693 actor
  claim), `:ttl`, `:extra` (additional claims).
  """
  @spec issue_access_token(map()) :: {String.t(), claims()}
  def issue_access_token(attrs) do
    now = Store.now()
    ttl = Map.get(attrs, :ttl, Config.access_token_ttl())

    claims =
      %{
        "iss" => Config.issuer(),
        "sub" => attrs.sub,
        "aud" => Map.get(attrs, :aud) || attrs.client_id,
        "client_id" => attrs.client_id,
        "iat" => now,
        "nbf" => now,
        "exp" => now + ttl,
        "jti" => Crypto.random_token(16),
        "scope" => attrs |> Map.get(:scopes, []) |> Scope.format()
      }
      |> put_if("act", Map.get(attrs, :act))
      |> Map.merge(Map.get(attrs, :extra, %{}))

    {sign(claims, "at+jwt"), claims}
  end

  @doc "Mints an OpenID Connect ID token."
  @spec issue_id_token(map(), String.t(), keyword()) :: String.t()
  def issue_id_token(user, client_id, opts \\ []) do
    now = Store.now()
    scopes = Keyword.get(opts, :scopes, [])

    claims =
      user
      |> TokenExchange.Users.claims(scopes)
      |> Map.merge(%{
        "iss" => Config.issuer(),
        "aud" => client_id,
        "azp" => client_id,
        "iat" => now,
        "exp" => now + Config.id_token_ttl(),
        "auth_time" => Keyword.get(opts, :auth_time, now)
      })
      |> put_if("nonce", Keyword.get(opts, :nonce))
      |> put_if("at_hash", at_hash(Keyword.get(opts, :access_token)))

    sign(claims, "JWT")
  end

  @doc """
  Creates a refresh token. Pass `:family_id` to continue an existing
  rotation family, otherwise a new family is started.
  """
  @spec issue_refresh_token(map()) :: String.t()
  def issue_refresh_token(attrs) do
    token = Crypto.random_token(32)
    now = Store.now()

    record = %{
      sub: attrs.sub,
      client_id: attrs.client_id,
      scopes: attrs.scopes,
      aud: Map.get(attrs, :aud),
      act: Map.get(attrs, :act),
      auth_time: Map.get(attrs, :auth_time, now),
      family_id: Map.get(attrs, :family_id) || Crypto.random_token(12),
      used: false,
      issued_at: now,
      expires_at: now + Config.refresh_token_ttl()
    }

    :ok = Store.put_refresh(token, record)
    token
  end

  @doc """
  Builds the standard token endpoint response (RFC 6749 §5.1).

  Options:
    * `:refresh` – also issue a refresh token (`true`, or a family id to rotate)
    * `:user` – user map, required to issue an ID token when `openid` is granted
    * `:nonce`, `:auth_time` – forwarded into the ID token
  """
  def token_response(attrs, opts \\ []) do
    {access_token, claims} = issue_access_token(attrs)

    base = %{
      "access_token" => access_token,
      "token_type" => "Bearer",
      "expires_in" => claims["exp"] - claims["iat"],
      "scope" => claims["scope"]
    }

    base =
      case Keyword.get(opts, :refresh) do
        nil ->
          base

        false ->
          base

        family ->
          family_id = if is_binary(family), do: family

          refresh_attrs =
            attrs
            |> Map.put(:family_id, family_id)
            |> Map.put(:auth_time, Keyword.get(opts, :auth_time))

          Map.put(base, "refresh_token", issue_refresh_token(refresh_attrs))
      end

    user = Keyword.get(opts, :user)

    if user && "openid" in Map.get(attrs, :scopes, []) do
      id_token =
        issue_id_token(user, attrs.client_id,
          scopes: attrs.scopes,
          nonce: Keyword.get(opts, :nonce),
          auth_time: Keyword.get(opts, :auth_time),
          access_token: access_token
        )

      Map.put(base, "id_token", id_token)
    else
      base
    end
  end

  # ---------------------------------------------------------------------------
  # Verification
  # ---------------------------------------------------------------------------

  @doc """
  Verifies a JWT issued by this server or by a configured trusted issuer.

  Options:
    * `:audience` – required audience (string); checked against `aud`
    * `:allow_external` – accept tokens from `trusted_issuers` (default `true`)
  """
  @spec verify_jwt(String.t() | nil, keyword()) :: {:ok, claims()} | {:error, String.t()}
  def verify_jwt(token, opts \\ [])

  def verify_jwt(token, _opts) when not is_binary(token) or token == "",
    do: {:error, "token missing"}

  def verify_jwt(token, opts) do
    with {:ok, unverified} <- peek_claims(token),
         {:ok, keys} <-
           keys_for_issuer(unverified["iss"], Keyword.get(opts, :allow_external, true)),
         {:ok, claims} <- verify_signature(token, keys),
         :ok <- check_times(claims),
         :ok <- check_audience(claims, Keyword.get(opts, :audience)),
         :ok <- check_revoked(claims),
         :ok <- check_consent(claims) do
      {:ok, claims}
    end
  end

  @doc "True if the token was issued by this server."
  def local?(%{"iss" => iss}), do: iss == Config.issuer()
  def local?(_), do: false

  @doc "True if `iss` is this server or a configured trusted issuer."
  def issuer_known?(%{"iss" => iss} = claims),
    do: local?(claims) or Enum.any?(Config.trusted_issuers(), &(issuer_of(&1) == iss))

  def issuer_known?(_), do: false

  defp peek_claims(token) do
    %JOSE.JWT{fields: fields} = JOSE.JWT.peek_payload(token)
    {:ok, fields}
  rescue
    _ -> {:error, "malformed JWT"}
  end

  defp keys_for_issuer(nil, _), do: {:error, "token has no iss claim"}

  defp keys_for_issuer(iss, allow_external) do
    cond do
      iss == Config.issuer() ->
        {:ok, [JOSE.JWK.to_public(Keys.signing_key())]}

      allow_external ->
        case Enum.find(Config.trusted_issuers(), &(issuer_of(&1) == iss)) do
          nil ->
            {:error, "untrusted issuer #{iss}"}

          entry ->
            {:ok, entry |> jwks_of() |> Map.get("keys", []) |> Enum.map(&JOSE.JWK.from_map/1)}
        end

      true ->
        {:error, "untrusted issuer #{iss}"}
    end
  end

  defp issuer_of(entry), do: entry[:issuer] || entry["issuer"]

  defp jwks_of(entry) do
    cond do
      jwks = entry[:jwks] || entry["jwks"] -> jwks
      path = entry[:jwks_path] || entry["jwks_path"] -> path |> File.read!() |> Jason.decode!()
      true -> %{"keys" => []}
    end
  end

  @allowed_algs ["RS256", "RS384", "RS512", "ES256", "ES384", "PS256"]

  defp verify_signature(token, keys) do
    Enum.find_value(keys, {:error, "invalid signature"}, fn jwk ->
      case JOSE.JWT.verify_strict(jwk, @allowed_algs, token) do
        {true, %JOSE.JWT{fields: claims}, _} -> {:ok, claims}
        _ -> nil
      end
    end)
  rescue
    _ -> {:error, "invalid signature"}
  end

  @leeway 30

  @doc "Checks `exp` (required) and `nbf`, allowing #{@leeway} s of clock skew."
  @spec check_times(claims()) :: :ok | {:error, String.t()}
  def check_times(claims) do
    now = Store.now()

    cond do
      not is_integer(claims["exp"]) ->
        {:error, "token has no exp claim"}

      claims["exp"] + @leeway < now ->
        {:error, "token expired"}

      is_integer(claims["nbf"]) and claims["nbf"] - @leeway > now ->
        {:error, "token not yet valid"}

      true ->
        :ok
    end
  end

  defp check_audience(_claims, nil), do: :ok

  defp check_audience(claims, audience) do
    if audience in List.wrap(claims["aud"]),
      do: :ok,
      else: {:error, "token audience does not include #{audience}"}
  end

  defp check_revoked(%{"jti" => jti}) when is_binary(jti) do
    if Store.revoked_jti?(jti), do: {:error, "token revoked"}, else: :ok
  end

  defp check_revoked(_), do: :ok

  # Revoking a consent also ends the tokens that were issued from it.
  defp check_consent(%{"consent_id" => id} = claims) do
    if not local?(claims) or Consents.active?(id),
      do: :ok,
      else: {:error, "the user's consent has ended"}
  end

  defp check_consent(_), do: :ok

  # ---------------------------------------------------------------------------

  defp sign(claims, typ) do
    jws = %{"alg" => "RS256", "kid" => Keys.kid(), "typ" => typ}
    {_, token} = Keys.signing_key() |> JOSE.JWT.sign(jws, claims) |> JOSE.JWS.compact()
    token
  end

  # OIDC Core §3.1.3.6: left-most half of SHA-256 of the access token.
  defp at_hash(nil), do: nil

  defp at_hash(access_token) do
    hash = Crypto.sha256(access_token)
    hash |> binary_part(0, div(byte_size(hash), 2)) |> Crypto.b64url()
  end

  defp put_if(map, _key, nil), do: map
  defp put_if(map, key, value), do: Map.put(map, key, value)
end
