# Uses the official Node image directly (multi-arch: amd64/aarch64).
# The Supervisor's BUILD_FROM base image has no Node, so it is ignored on purpose.
FROM node:22.24.0-alpine3.25@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400

ENV NODE_ENV=production
WORKDIR /app
COPY app/package.json app/package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY app/server.mjs ./

EXPOSE 8099
CMD ["node", "/app/server.mjs"]
