# Multi-stage full-stack build (React Frontend + Node/Express Forensic Lab API)
FROM node:22-alpine AS frontend-build
WORKDIR /build/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM node:22-bookworm-slim
WORKDIR /app/backend

# Open-source forensic toolchain:
# - Image Forensics: libimage-exiftool-perl (exiftool), python3-pil (Pillow), python3-numpy (+ Node sharp/exifr built-in)
# - Log Analysis: yara, tshark, zircolite, chainsaw
# Build with `--build-arg INSTALL_FORENSIC_TOOLS=true` to bake all native CLI binaries into the container.
ARG INSTALL_FORENSIC_TOOLS=false
RUN if [ "$INSTALL_FORENSIC_TOOLS" = "true" ]; then \
      apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates curl tar libimage-exiftool-perl yara tshark python3 python3-pip python3-pil python3-numpy \
      && pip3 install --no-cache-dir --break-system-packages zircolite \
      && curl -fsSL https://github.com/WithSecureLabs/chainsaw/releases/latest/download/chainsaw_x86_64-unknown-linux-gnu.tar.gz \
         | tar -xz -C /usr/local/bin --strip-components=1 chainsaw/chainsaw \
      && rm -rf /var/lib/apt/lists/*; \
    fi

COPY backend/package*.json ./
RUN npm ci --omit=dev
COPY backend/ ./
COPY database/ /app/database/
COPY --from=frontend-build /build/frontend/dist /app/frontend/dist

EXPOSE 4000
CMD ["node", "src/server.js"]
