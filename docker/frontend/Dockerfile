FROM node:20-alpine AS build

WORKDIR /app/frontend

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY frontend/ ./
RUN npm run build

FROM node:20-alpine

WORKDIR /app

RUN addgroup -S app && adduser -S app -G app

COPY --chown=app:app deploy/remote/serve_frontend_node.mjs /app/deploy/remote/serve_frontend_node.mjs
COPY --from=build --chown=app:app /app/frontend/dist /app/frontend/dist

USER app

EXPOSE 5173

CMD ["node", "/app/deploy/remote/serve_frontend_node.mjs", \
     "--root", "/app/frontend/dist", \
     "--host", "0.0.0.0", \
     "--port", "5173", \
     "--api-proxy", "http://backend:8000"]
