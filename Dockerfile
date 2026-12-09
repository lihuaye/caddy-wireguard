# syntax=docker/dockerfile:1.7

# Caddy with caddy-anytls and this WireGuard outbound built in. Upstream
# caddy-anytls no longer publishes a WireGuard image variant, so this is
# the supported way to get both modules into one binary.
#
#   docker build -t caddy-anytls-wireguard .
#
# On networks where proxy.golang.org is unreachable:
#
#   docker build --build-arg GOPROXY=https://goproxy.cn,direct -t caddy-anytls-wireguard .
#
# The plugin is compiled from the checked-out source; CADDY_ANYTLS_VERSION
# picks the caddy-anytls release and must satisfy the requirement in go.mod.
# Keep the caddy image tags in sync with the caddy version in go.mod.
FROM caddy:2.11.4-builder AS builder

ARG GOPROXY=https://proxy.golang.org,direct
ARG CADDY_ANYTLS_VERSION=v0.5.1
ENV GOPROXY=$GOPROXY

WORKDIR /src
COPY . .

RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    xcaddy build "$CADDY_VERSION" \
        --with github.com/evaneonf/caddy-anytls@"$CADDY_ANYTLS_VERSION" \
        --with github.com/lihuaye/caddy-wireguard=/src \
        --output /usr/bin/caddy

FROM caddy:2.11.4

COPY --from=builder /usr/bin/caddy /usr/bin/caddy
