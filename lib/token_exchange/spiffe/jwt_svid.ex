defmodule TokenExchange.Spiffe.JwtSvid do
  @moduledoc """
  JWT-SVID validation.

  The verification keys come from the trust domain in the token's own `sub`, so
  a valid signature proves that the trust domain issued that SPIFFE ID. An `iss`
  claim, if there is one, plays no part.

  The token must be addressed to this server and nobody else: `aud` has to be
  the issuer identifier as its only value. This keeps an SVID that a workload
  sent to some other service from being replayed here.
  """

  alias TokenExchange.{Config, Spiffe, Tokens}

  # The only claims passed on: `scope` and `may_act` can only narrow an exchange.
  @claims ~w(sub aud exp nbf iat jti scope may_act)

  @algs ~w(RS256 RS384 RS512 ES256 ES384 ES512 PS256 PS384 PS512)

  @doc """
  Verifies a JWT-SVID. In the returned claims `iss` is the trust domain that was
  actually verified (`spiffe://example.org`), whatever the token itself said.
  """
  @spec verify(term()) :: {:ok, Tokens.claims()} | {:error, String.t()}
  def verify(token) when is_binary(token) do
    with {:ok, header, unverified} <- peek(token),
         :ok <- check_typ(header),
         {:ok, spiffe_id} <- Spiffe.ID.parse(unverified["sub"]),
         {:ok, keys} <- Spiffe.Bundles.jwt_keys(spiffe_id.trust_domain),
         {:ok, claims} <- verify_signature(token, select(keys, header["kid"])),
         :ok <- Tokens.check_times(claims),
         :ok <- check_audience(claims) do
      {:ok, claims |> Map.take(@claims) |> Map.put("iss", "spiffe://" <> spiffe_id.trust_domain)}
    end
  end

  def verify(_), do: {:error, "token missing"}

  @doc """
  True if the token's (unverified) subject is a SPIFFE ID and its `iss`, if any,
  is neither this server nor a configured trusted issuer. Only decides which validator applies; it proves nothing.
  """
  @spec candidate?(term()) :: boolean()
  def candidate?(token) when is_binary(token) do
    case peek(token) do
      {:ok, _, claims} -> Spiffe.ID.spiffe?(claims["sub"]) and not Tokens.issuer_known?(claims)
      _ -> false
    end
  end

  def candidate?(_), do: false

  defp peek(token) do
    %JOSE.JWT{fields: claims} = JOSE.JWT.peek_payload(token)
    header = token |> JOSE.JWS.peek_protected() |> Jason.decode!()
    if is_map(header), do: {:ok, header, claims}, else: {:error, "malformed JWT"}
  rescue
    _ -> {:error, "malformed JWT"}
  end

  # Also rejects this server's own access tokens (typ at+jwt).
  defp check_typ(%{"typ" => typ}) when typ not in ["JWT", "JOSE"],
    do: {:error, "not a JWT-SVID (typ #{inspect(typ)})"}

  defp check_typ(_), do: :ok

  defp select(keys, nil), do: keys
  defp select(keys, kid), do: Enum.filter(keys, &(&1.fields["kid"] == kid))

  defp verify_signature(token, keys) do
    Enum.find_value(keys, {:error, "invalid signature"}, fn jwk ->
      case verify_with(jwk, token) do
        {true, %JOSE.JWT{fields: claims}, _} -> {:ok, claims}
        _ -> nil
      end
    end)
  end

  # Rescued per key: a bundle may mix RSA and EC keys, and JOSE can raise when
  # the key type does not fit the token's alg.
  defp verify_with(jwk, token) do
    JOSE.JWT.verify_strict(jwk, @algs, token)
  rescue
    _ -> :error
  end

  defp check_audience(claims) do
    if List.wrap(claims["aud"]) == [Config.issuer()],
      do: :ok,
      else: {:error, "JWT-SVID audience must be exactly #{Config.issuer()}"}
  end
end
