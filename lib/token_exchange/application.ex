defmodule TokenExchange.Application do
  @moduledoc false

  use Application
  require Logger

  @impl true
  def start(_type, _args) do
    :ok = TokenExchange.Keys.init!()
    :ok = TokenExchange.Clients.load!()
    :ok = TokenExchange.Users.load!()

    children =
      [TokenExchange.Store, TokenExchange.Consents, TokenExchange.Spiffe.Bundles] ++
        if TokenExchange.Config.get(:server, true) do
          port = TokenExchange.Config.get(:port, 4000)

          Logger.info(
            "TokenExchange listening on port #{port} (issuer #{TokenExchange.Config.issuer()})"
          )

          [{Bandit, plug: TokenExchange.Web.Router, port: port}]
        else
          []
        end

    Supervisor.start_link(children, strategy: :one_for_one, name: TokenExchange.Supervisor)
  end
end
