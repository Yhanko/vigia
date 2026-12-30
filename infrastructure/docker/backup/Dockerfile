# Automatic encrypted PostgreSQL backups (TASKS 2.9 go-live, README §16.6,
# docs/runbooks/postgres-backup-restore.md, CTO #97).
#
# - pg_dump comes from the same TimescaleDB image as the database, so client
#   and server major versions always match (pg_dump refuses a newer server).
# - age v1.2.1 is built from source in a temporary module pinning
#   golang.org/x/crypto v0.55.0 on the same pinned Go 1.27.5 toolchain as the
#   main Dockerfile; the container only ever holds the age PUBLIC key, so it
#   can write backups but never read them back.

ARG GO_IMAGE=golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868
ARG DB_IMAGE=timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94

FROM ${GO_IMAGE} AS age
ENV CGO_ENABLED=0 \
    GOTOOLCHAIN=local \
    GOFLAGS=-trimpath
WORKDIR /src
RUN go mod init agebuild \
 && go get filippo.io/age/cmd/age@v1.2.1 golang.org/x/crypto@v0.55.0 \
 && go build -ldflags="-s -w" -o /out/age filippo.io/age/cmd/age

FROM ${DB_IMAGE} AS runtime
USER root
RUN apk upgrade --no-cache \
 && rm -f /usr/local/bin/gosu \
          /usr/local/bin/timescaledb-tune \
          /usr/local/bin/timescaledb-parallel-copy
COPY --from=age /out/age /usr/local/bin/age
COPY infrastructure/docker/backup/vigia-backup.sh /usr/local/bin/vigia-backup.sh
RUN chmod 0555 /usr/local/bin/vigia-backup.sh \
 && mkdir -p /backups && chown postgres:postgres /backups && chmod 0700 /backups
USER postgres
VOLUME ["/backups"]
HEALTHCHECK --interval=5m --timeout=10s --start-period=10m \
  CMD ["/usr/local/bin/vigia-backup.sh", "check"]
ENTRYPOINT ["/usr/local/bin/vigia-backup.sh"]
CMD ["run"]
