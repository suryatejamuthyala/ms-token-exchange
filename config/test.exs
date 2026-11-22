import Config

config :token_exchange,
  server: false,
  issuer: "http://localhost:4000",
  device_poll_interval: 0

config :logger, level: :warning
