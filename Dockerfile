FROM golang:1.26.2-alpine AS build
RUN apk add --no-cache git ca-certificates
WORKDIR /src
COPY . .
RUN ./scripts/bootstrap.sh \
 && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/authd ./cmd/authd \
 && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/authctl ./cmd/authctl

FROM alpine:3.22
RUN apk add --no-cache ca-certificates \
 && addgroup -S authx \
 && adduser -S -G authx authx \
 && mkdir -p /app/state \
 && chown -R authx:authx /app
WORKDIR /app
COPY --from=build /out/authd /usr/local/bin/authd
COPY --from=build /out/authctl /usr/local/bin/authctl
COPY --chown=authx:authx policy /app/policy
COPY --chown=authx:authx config.example.json config.production.example.json config.compose.sqlite.json config.compose.postgres.json /app/
USER authx
ENV AUTHX_ENV_FILE=/app/state/.env
EXPOSE 8080
VOLUME ["/app/state"]
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/authd"]
CMD ["-config", "/app/config.compose.sqlite.json"]
