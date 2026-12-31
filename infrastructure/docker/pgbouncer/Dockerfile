# PgBouncer in transaction mode for the API pool (README §13.9,
# docs/runbooks/pool-de-ligacoes.md). Alpine package on a pinned base.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache 'pgbouncer=~1.25'
COPY infrastructure/docker/pgbouncer/entrypoint.sh /usr/local/bin/vigia-pgbouncer.sh
RUN chmod 0555 /usr/local/bin/vigia-pgbouncer.sh
USER 65532:65532
EXPOSE 6432
ENTRYPOINT ["/usr/local/bin/vigia-pgbouncer.sh"]
