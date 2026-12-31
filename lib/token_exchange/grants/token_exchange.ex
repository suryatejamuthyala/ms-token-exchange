defmodule TokenExchange.Grants.TokenExchange do
  @moduledoc """
  OAuth 2.0 Token Exchange (RFC 8693).

  A client (typically a backend service) trades a token it received for a new
  token suitable for calling another service.

  ## Request parameters

    * `subject_token` / `subject_token_type` (required) – the token being exchanged
    * `actor_token` / `actor_token_type` (optional) – identity of the acting party.
      Presence switches from *impersonation* to *delegation*.
    * `requested_token_type` – `...:access_token` (default) or `...:jwt`
    * `audience` / `resource` – target service(s)
    * `scope` – must be a subset of the subject token's scope (down-scoping)

  ## Semantics

    * **Impersonation** (no actor token): the new token's `sub` is the subject;
      callers downstream cannot tell an exchange happened. Requires
      `token_exchange.allow_impersonation`.
    * **Delegation** (actor token): the new token's `sub` is the subject and the
      `act` claim records the actor (nesting any previous `act` chain). If the
      subject token carries a `may_act` claim the actor must match it.
      Requires `token_exchange.allow_delegation`.

  Subject/actor tokens may be issued by this server or by any configured
  trusted issuer. With type `...:jwt` they may also be SPIFFE JWT-SVIDs from a
  configured trust domain, so a workload can act with its SPIFFE identity.
  """

  @behaviour TokenExchange.Grants.Grant

  alias TokenExchange.{OAuthError, Scope, Spiffe, Tokens}

  @prefix "urn:ietf:params:oauth:token-type:"
  @access_token @prefix <> "access_token"
  @jwt @prefix <> "jwt"
  @id_token @prefix <> "id_token"

  @supported_subject_types [@access_token, @jwt, @id_token]
  @supported_requested_types [@access_token, @jwt]

  def token_types, do: %{access_token: @access_token, jwt: @jwt, id_token: @id_token}

  @impl true
  def grant_type, do: "urn:ietf:params:oauth:grant-type:token-exchange"

  @impl true
  def handle(params, client) do
    policy = client.token_exchange

    with {:ok, subject} <- validate_token(params, "subject_token", required: true),
         {:ok, actor} <- validate_token(params, "actor_token", required: false),
         {:ok, requested_type} <- requested_type(params["requested_token_type"]),
         :ok <- check_mode(policy, actor),
         :ok <- check_may_act(subject, actor),
         {:ok, aud} <- resolve_audience(params, policy, client),
         {:ok, scopes} <- resolve_scope(params["scope"], subject, client) do
      attrs = %{
        sub: subject["sub"],
        client_id: client.client_id,
        scopes: scopes,
        aud: aud,
        act: build_act(subject, actor, client),
        extra: carry_over_claims(subject)
      }

      response = Tokens.token_response(attrs)

      {:ok,
       response
       |> Map.put("issued_token_type", requested_type)
       |> Map.put("token_type", if(requested_type == @access_token, do: "Bearer", else: "N_A"))}
    end
  end

  # -- validation ------------------------------------------------------------

  defp validate_token(params, name, required: required) do
    token = params[name]
    type = params[name <> "_type"]

    cond do
      is_nil(token) and required ->
        {:error, OAuthError.invalid_request("#{name} is required")}

      is_nil(token) and not is_nil(type) ->
        {:error, OAuthError.invalid_request("#{name}_type sent without #{name}")}

      is_nil(token) ->
        {:ok, nil}

      is_nil(type) ->
        {:error, OAuthError.invalid_request("#{name}_type is required")}

      type not in @supported_subject_types ->
        {:error, OAuthError.invalid_request("unsupported #{name}_type #{type}")}

      true ->
        case verify(token, type) do
          {:ok, claims} -> {:ok, claims}
          {:error, reason} -> {:error, OAuthError.invalid_grant("#{name} is invalid: #{reason}")}
        end
    end
  end

  defp verify(token, type) do
    if type == @jwt and Spiffe.JwtSvid.candidate?(token),
      do: Spiffe.JwtSvid.verify(token),
      else: Tokens.verify_jwt(token)
  end

  defp requested_type(nil), do: {:ok, @access_token}
  defp requested_type(t) when t in @supported_requested_types, do: {:ok, t}

  defp requested_type(t),
    do: {:error, OAuthError.invalid_request("unsupported requested_token_type #{t}")}

  defp check_mode(policy, nil) do
    if Map.get(policy, :allow_impersonation, false),
      do: :ok,
      else: {:error, OAuthError.unauthorized_client("client may not perform impersonation")}
  end

  defp check_mode(policy, _actor) do
    if Map.get(policy, :allow_delegation, false),
      do: :ok,
      else: {:error, OAuthError.unauthorized_client("client may not perform delegation")}
  end

  # RFC 8693 §4.4: may_act lists the parties authorised to act for the subject.
  defp check_may_act(_subject, nil), do: :ok
  defp check_may_act(%{"may_act" => nil}, _actor), do: :ok

  defp check_may_act(%{"may_act" => may_act}, actor) when is_map(may_act) do
    if may_act["sub"] == actor["sub"],
      do: :ok,
      else:
        {:error,
         OAuthError.invalid_grant("actor is not permitted by the subject token's may_act claim")}
  end

  defp check_may_act(_subject, _actor), do: :ok

  defp resolve_audience(params, policy, client) do
    requested = List.wrap(params["audience"]) ++ List.wrap(params["resource"])
    allowed = Map.get(policy, :allowed_audiences)

    cond do
      requested == [] ->
        {:ok, client.client_id}

      is_list(allowed) and not Enum.all?(requested, &(&1 in allowed)) ->
        {:error, OAuthError.invalid_target("requested audience is not allowed for this client")}

      true ->
        {:ok, TokenExchange.Grants.unwrap(requested)}
    end
  end

  # Down-scoping: the result can never exceed what the subject token had (when
  # it carried a scope) nor what the exchanging client may request.
  defp resolve_scope(requested, subject, client) do
    subject_scopes = Scope.parse(subject["scope"] || subject["scp"])

    ceiling =
      case subject_scopes do
        [] -> client.scopes
        scopes -> Enum.filter(scopes, &(&1 in client.scopes))
      end

    Scope.resolve(requested, ceiling, ceiling)
  end

  # Actor chain: the current actor goes on top; any prior act nests inside.
  defp build_act(_subject, nil, _client), do: nil

  defp build_act(subject, actor, _client) do
    act = %{"sub" => actor["sub"]}
    act = if Tokens.local?(actor), do: act, else: Map.put(act, "iss", actor["iss"])

    case subject["act"] do
      nil -> act
      prior -> Map.put(act, "act", prior)
    end
  end

  defp carry_over_claims(subject) do
    subject
    |> Map.take(["email", "name", "preferred_username", "tid", "oid"])
    |> then(fn claims ->
      if Tokens.local?(subject), do: claims, else: Map.put(claims, "subject_iss", subject["iss"])
    end)
  end
end
