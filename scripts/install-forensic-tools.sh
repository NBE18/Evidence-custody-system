#!/usr/bin/env bash
# Installs free, open-source forensic log analysis tools on Debian / Ubuntu Linux
# for native execution by DECCS Log Analysis Lab (ISO/IEC 27037 read-only mode).
set -euo pipefail

sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
  ca-certificates curl tar yara tshark python3 python3-pip

# 1. Zircolite (EVTX, Auditd & JSON Sigma rule detection)
pip3 install --break-system-packages zircolite

# 2. Chainsaw (Windows EVTX + Sigma threat hunting)
curl -fsSL https://github.com/WithSecureLabs/chainsaw/releases/latest/download/chainsaw_x86_64-unknown-linux-gnu.tar.gz \
  | sudo tar -xz -C /usr/local/bin --strip-components=1 chainsaw/chainsaw
sudo chmod +x /usr/local/bin/chainsaw

# 3. Plaso / log2timeline (optional unified super-timeline)
# sudo add-apt-repository -y ppa:gift/stable && sudo apt-get install -y plaso-tools

echo "Installed versions:"
yara --version
tshark --version | head -n 1
chainsaw --version || true
