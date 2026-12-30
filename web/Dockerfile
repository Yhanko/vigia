# syntax=docker/dockerfile:1.7
# Frontend SPA do Vigia (React + Vite + nginx unprivileged, TASKS 2.8, CTO #98).
# Ambas as imagens base estão fixadas por versão e digest; pacotes Alpine são
# actualizados em build e o processo final corre sem root (101:101).

ARG NODE_IMAGE=node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f
ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:1.31-alpine-slim@sha256:a8cb0f33d51fa107c96fd2bd3a71aaf564ec131e9d2bdf8700944f0ed8b170d7

FROM ${NODE_IMAGE} AS builder
WORKDIR /app
RUN corepack enable
COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm run build

FROM ${NGINX_IMAGE} AS runtime
USER root
RUN apk upgrade --no-cache
USER 101:101
COPY web/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /app/dist /usr/share/nginx/html
EXPOSE 8080
