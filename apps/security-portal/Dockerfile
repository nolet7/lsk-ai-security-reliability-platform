FROM node:25-alpine AS build
WORKDIR /app
COPY apps/security-portal/package.json apps/security-portal/package-lock.json ./
RUN npm ci --ignore-scripts
COPY apps/security-portal .
RUN rm public/config.json && npm test && npm run build

FROM nginxinc/nginx-unprivileged:1.31-alpine
USER root
RUN apk upgrade --no-cache
COPY --from=build /app/dist /usr/share/nginx/html
COPY apps/security-portal/nginx.conf.template /etc/nginx/templates/default.conf.template
COPY apps/security-portal/proxy.inc /etc/nginx/proxy.inc
USER 101
# Substitute only our own variables; nginx's $uri and friends must survive.
ENV NGINX_ENVSUBST_FILTER="^(OIDC_|DNS_|GATEWAY_|MCP_|APPROVAL_|AUDIT_|EVALUATION_|INCIDENTS_)"
EXPOSE 8080
