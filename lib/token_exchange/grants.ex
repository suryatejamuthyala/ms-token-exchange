defmodule TokenExchange.Grants do
  @moduledoc """
  Dispatches token requests to the matching grant handler after checking the
  client is allowed to use that grant.
  """

  alias TokenExchange.{Clients, OAuthError}
  alias TokenExchange.Grants

  @handlers [
    Grants.AuthorizationCode,
    Grants.ClientCredentials,
    Grants.RefreshToken,
    Grants.Password,
    Grants.DeviceCode,
    Grants.TokenExchange,
    Grants.JwtBearer
  ]

  @doc "All grant type identifiers this server supports."
  def supported, do: Enum.map(@handlers, & &1.grant_type())

  @spec handle(map(), map()) :: {:ok, map()} | {:error, OAuthError.t()}
  def handle(%{"grant_type" => grant_type} = params, client) when is_binary(grant_type) do
    case Enum.find(@handlers, &(&1.grant_type() == grant_type)) do
      nil ->
        {:error, OAuthError.unsupported_grant_type("grant_type #{grant_type} is not supported")}

      handler ->
        if Clients.grant_allowed?(client, grant_type),
          do: handler.handle(params, client),
          else:
            {:error,
             OAuthError.unauthorized_client("client may not use grant_type #{grant_type}")}
    end
  end

  def handle(_params, _client), do: {:error, OAuthError.invalid_request("grant_type is required")}

  @doc """
  Resolves the `audience` / `resource` parameters (RFC 8707) against the
  client's optional `allowed_audiences` list.
  """
  def resolve_audience(params, client, default) do
    requested = List.wrap(params["audience"]) ++ List.wrap(params["resource"])

    case requested do
      [] ->
        {:ok, default}

      auds ->
        allowed = client.allowed_audiences

        if is_nil(allowed) or Enum.all?(auds, &(&1 in allowed)) do
          {:ok, unwrap(auds)}
        else
          {:error, OAuthError.invalid_target("audience not allowed for this client")}
        end
    end
  end

  def unwrap([single]), do: single
  def unwrap(list), do: list
end
