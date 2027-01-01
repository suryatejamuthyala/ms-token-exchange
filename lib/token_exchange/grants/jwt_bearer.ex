defmodule TokenExchange.Grants.JwtBearer do
  @moduledoc """
  JWT Bearer authorization grant (RFC 7523 §2.1) and the Microsoft Entra ID
  style **On-Behalf-Of** (OBO) flow built on top of it.

  ## On-Behalf-Of

      grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
      requested_token_use=on_behalf_of
      assertion=<access token the middle-tier API received>
      scope=downstream.read

  The middle-tier API (the authenticated client) exchanges the user's token
  for a new token targeting a downstream API. The assertion's `aud` must be
  the middle-tier client itself, which proves the token was meant for it.
  The resulting token keeps the user as `sub` and records the middle tier as
  `act.sub` and `azp`. A refresh token is issued when `offline_access` is
  granted, mirroring Entra ID.

  ## Plain RFC 7523 assertion

  Without `requested_token_use`, the assertion is a JWT signed by a trusted
  issuer whose `aud` includes this server's issuer or token endpoint; its
  `sub` becomes the subject of the issued access token.
  """

  @behaviour TokenExchange.Grants.Grant

  alias TokenExchange.{Config, Grants, OAuthError, Scope, Tokens}

  @impl true
  def grant_type, do: "urn:ietf:params:oauth:grant-type:jwt-bearer"

  @impl true
  def handle(%{"requested_token_use" => "on_behalf_of"} = params, client),
    do: on_behalf_of(params, client)

  def handle(%{"requested_token_use" => other}, _client) when is_binary(other),
    do: {:error, OAuthError.invalid_request("unsupported requested_token_use #{other}")}

  def handle(params, client), do: assertion_grant(params, client)

  # -- On-Behalf-Of ----------------------------------------------------------

  defp on_behalf_of(params, %{public: true}) when is_map(params),
    do: {:error, OAuthError.unauthorized_client("on_behalf_of requires a confidential client")}

  defp on_behalf_of(params, client) do
    with {:ok, claims} <- verify(params["assertion"], audience: client.client_id),
         :ok <- require_user(claims),
         :ok <- require_present_user(claims),
         {:ok, scopes} <- Scope.resolve(params["scope"], client.scopes, []),
         {:ok, aud} <- Grants.resolve_audience(params, client, client.client_id) do
      act = %{"sub" => client.client_id}
      act = if claims["act"], do: Map.put(act, "act", claims["act"]), else: act

      attrs = %{
        sub: claims["sub"],
        client_id: client.client_id,
        scopes: scopes,
        aud: aud,
        act: act,
        extra: Map.take(claims, ["email", "name", "preferred_username", "tid", "oid"])
      }

      refresh = "refresh_token" in client.grant_types and "offline_access" in scopes
      {:ok, Tokens.token_response(attrs, refresh: refresh)}
    end
  end

  # On-behalf-of can widen scopes and issue refresh tokens, which would outlive
  # the limits that the user agreed to. Token exchange keeps them.
  defp require_present_user(%{"consent_id" => _}),
    do:
      {:error,
       OAuthError.invalid_grant(
         "tokens from a standing consent can only be used in token exchange"
       )}

  defp require_present_user(_), do: :ok

  defp require_user(%{"sub" => sub, "client_id" => sub}),
    do:
      {:error,
       OAuthError.invalid_grant("on_behalf_of requires a user token, not an app-only token")}

  # A token whose subject is a SPIFFE ID represents a workload.
  defp require_user(%{"sub" => "spiffe://" <> _}),
    do: {:error, OAuthError.invalid_grant("a workload identity is not a user")}

  defp require_user(%{"sub" => sub}) when is_binary(sub), do: :ok
  defp require_user(_), do: {:error, OAuthError.invalid_grant("assertion has no sub claim")}

  # -- RFC 7523 --------------------------------------------------------------

  defp assertion_grant(params, client) do
    valid_audiences = [Config.issuer(), Config.endpoint("/oauth2/token")]

    with {:ok, claims} <- verify(params["assertion"], []),
         :ok <- check_audience(claims, valid_audiences),
         :ok <- require_user(claims),
         {:ok, scopes} <- Scope.resolve(params["scope"], client.scopes, []),
         {:ok, aud} <- Grants.resolve_audience(params, client, client.client_id) do
      attrs = %{
        sub: claims["sub"],
        client_id: client.client_id,
        scopes: scopes,
        aud: aud,
        extra: if(Tokens.local?(claims), do: %{}, else: %{"subject_iss" => claims["iss"]})
      }

      {:ok, Tokens.token_response(attrs)}
    end
  end

  defp check_audience(claims, valid) do
    if Enum.any?(List.wrap(claims["aud"]), &(&1 in valid)),
      do: :ok,
      else:
        {:error, OAuthError.invalid_grant("assertion audience must be this authorization server")}
  end

  defp verify(nil, _opts), do: {:error, OAuthError.invalid_request("assertion is required")}

  defp verify(assertion, opts) do
    case Tokens.verify_jwt(assertion, opts) do
      {:ok, claims} -> {:ok, claims}
      {:error, reason} -> {:error, OAuthError.invalid_grant("assertion is invalid: #{reason}")}
    end
  end
end
