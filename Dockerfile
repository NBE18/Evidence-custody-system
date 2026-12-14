# Multi-stage full-stack build (React Frontend + Node/Express Forensic API)
FROM node:22-alpine AS frontend-build
WORKDIR /build/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM node:22-alpine
WORKDIR /app/backend
COPY backend/package*.json ./
RUN npm ci --omit=dev
COPY backend/ ./
COPY database/ /app/database/
COPY --from=frontend-build /build/frontend/dist /app/frontend/dist

EXPOSE 4000
CMD ["node", "src/server.js"]
