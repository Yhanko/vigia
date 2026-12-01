# Automatic encrypted PostgreSQL backups (TASKS 2.9 go-live, README §16.6,
# docs/runbooks/postgres-backup-restore.md).
#
# - pg_dump comes from the same TimescaleDB image as the database, so client
#   and server major versions always match (pg_dump refuses a newer server).
# - age v1.2.1 is built from source with the pinned Go image; the container
#   only ever holds the age PUBLIC key, so it can write backups but never read
#   them back (a compromised backup host cannot decrypt old dumps).

ARG GO_IMAGE=golang:1.27.4-alpine3.24@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280
ARG DB_IMAGE=timescale/timescaledb:2.32.1-pg18@sha256:70e6526ad8e31e3f4833f2c5863b50b92d7a6bee4d432ad1f660e2c6dd956d94

FROM ${GO_IMAGE} AS age
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
RUN go install -ldflags="-s -w" filippo.io/age/cmd/age@v1.2.1

FROM ${DB_IMAGE} AS runtime
COPY --from=age /go/bin/age /usr/local/bin/age
COPY infrastructure/docker/backup/vigia-backup.sh /usr/local/bin/vigia-backup.sh
RUN chmod 0555 /usr/local/bin/vigia-backup.sh \
 && mkdir -p /backups && chown postgres:postgres /backups && chmod 0700 /backups
USER postgres
VOLUME ["/backups"]
HEALTHCHECK --interval=5m --timeout=10s --start-period=10m \
  CMD ["/usr/local/bin/vigia-backup.sh", "check"]
ENTRYPOINT ["/usr/local/bin/vigia-backup.sh"]
CMD ["run"]
