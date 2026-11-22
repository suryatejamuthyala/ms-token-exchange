# syntax=docker/dockerfile:1

# ---------- build stage ----------
ARG ELIXIR_VERSION=1.18.4
ARG OTP_VERSION=27.3.4
ARG DEBIAN_VERSION=bookworm-20250428-slim

FROM hexpm/elixir:${ELIXIR_VERSION}-erlang-${OTP_VERSION}-debian-${DEBIAN_VERSION} AS build

RUN apt-get update -y && apt-get install -y --no-install-recommends build-essential git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
ENV MIX_ENV=prod

RUN mix local.hex --force && mix local.rebar --force

COPY mix.exs mix.lock ./
RUN mix deps.get --only prod
COPY config/config.exs config/prod.exs config/
RUN mix deps.compile

COPY lib lib
COPY config/runtime.exs config/
RUN mix compile && mix release

# ---------- runtime stage ----------
FROM debian:${DEBIAN_VERSION} AS runtime

RUN apt-get update -y && apt-get install -y --no-install-recommends libstdc++6 openssl libncurses6 locales ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && sed -i '/en_US.UTF-8/s/^# //g' /etc/locale.gen && locale-gen

ENV LANG=en_US.UTF-8 LANGUAGE=en_US:en LC_ALL=en_US.UTF-8 \
    MIX_ENV=prod PORT=4000

WORKDIR /app
RUN useradd --system --uid 10001 --home /app app && chown app /app
COPY --from=build --chown=app:root /app/_build/prod/rel/token_exchange ./

USER app
EXPOSE 4000

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s \
  CMD curl -fsS http://localhost:${PORT}/health || exit 1

CMD ["/app/bin/token_exchange", "start"]
