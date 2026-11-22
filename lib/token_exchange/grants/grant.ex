defmodule TokenExchange.Grants.Grant do
  @moduledoc "Behaviour implemented by every grant type handler."

  @callback grant_type() :: String.t()
  @callback handle(params :: map(), client :: map()) ::
              {:ok, map()} | {:error, TokenExchange.OAuthError.t()}
end
