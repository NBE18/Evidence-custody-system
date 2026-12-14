#!/usr/bin/env bash
# Installs free, open-source Forensic Lab tools (Log Analysis + Image Forensics)
# on Debian / Ubuntu Linux for native read-only execution by DECCS.
set -euo pipefail

sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
  ca-certificates curl tar libimage-exiftool-perl yara tshark \
  python3 python3-pip python3-pil python3-numpy

# 1. Zircolite (EVTX, Auditd & JSON Sigma rule detection)
pip3 install --break-system-packages zircolite

# 2. Chainsaw (Windows EVTX + Sigma threat hunting)
curl -fsSL https://github.com/WithSecureLabs/chainsaw/releases/latest/download/chainsaw_x86_64-unknown-linux-gnu.tar.gz \
  | sudo tar -xz -C /usr/local/bin --strip-components=1 chainsaw/chainsaw
sudo chmod +x /usr/local/bin/chainsaw

echo "Installed forensic engine versions:"
exiftool -ver
yara --version
tshark --version | head -n 1
chainsaw --version || true
