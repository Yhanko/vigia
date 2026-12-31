# syntax=docker/dockerfile:1.7
# Frontend SPA do Vigia (React + Vite + nginx unprivileged, TASKS 2.8, CTO #98).
# Ambas as imagens base estão fixadas por versão e digest; pacotes Alpine são
# actualizados em build e o processo final corre sem root (101:101).

ARG NODE_IMAGE=node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f
ARG NGINX_IMAGE=nginx:1.31.11-alpine-slim@sha256:16e1ee2677b0d3bd86f318c5d92e53e77fd84ee60a51313f712b805367059865

FROM ${NODE_IMAGE} AS builder
WORKDIR /app
RUN corepack enable
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm run build

FROM ${NGINX_IMAGE} AS runtime
# The official image, because nginx-unprivileged is months behind on security
# fixes. Without root, and writing only to /tmp.
RUN sed -i -e '/^user /d' -e 's#^pid .*#pid /tmp/nginx.pid;#' \
      -e 's#^http {#http {\n    client_body_temp_path /tmp/client_temp;\n    proxy_temp_path /tmp/proxy_temp;\n    fastcgi_temp_path /tmp/fastcgi_temp;\n    uwsgi_temp_path /tmp/uwsgi_temp;\n    scgi_temp_path /tmp/scgi_temp;#' \
      /etc/nginx/nginx.conf
USER root
RUN apk upgrade --no-cache
USER 101:101
COPY web/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /app/dist /usr/share/nginx/html
EXPOSE 8080
