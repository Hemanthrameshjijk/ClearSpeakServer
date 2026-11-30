#!/bin/sh
# ClearSpeak Admin Server installer (Linux with Docker). Usage: sudo ./install.sh <hostname agents will use>
set -eu
cd "$(dirname "$0")"
command -v docker >/dev/null || { echo "Docker is not installed."; exit 1; }
HOST="${1:-}"
[ -n "$HOST" ] || { echo "Usage: $0 <hostname>, for example clearspeak.company.local"; exit 2; }
if [ ! -f .env ]; then
  rand() { head -c 48 /dev/urandom | base64 | tr -d '/+=\n' | head -c "$1"; }
  sed -e "s|^LICSRV_HOSTNAME=.*|LICSRV_HOSTNAME=$HOST|" \
      -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(rand 32)|" \
      -e "s|^LICSRV_SESSION_SECRET=.*|LICSRV_SESSION_SECRET=$(rand 48)|" \
      -e "s|^LICSRV_KEY_PASSPHRASE=.*|LICSRV_KEY_PASSPHRASE=$(rand 32)|" .env.example > .env
  chmod 600 .env
  echo "Wrote .env. Back it up somewhere safe: without LICSRV_KEY_PASSPHRASE the server key cannot be opened."
fi
mkdir -p certs
if [ -f images.tar ]; then docker load -i images.tar; fi   # offline bundle
docker compose up -d
echo
echo "Started. Open https://$HOST/setup in a browser on this network, create the owner sign-in and enter the"
echo "activation code from ClearSpeak. The server needs outbound HTTPS to $(grep '^LICSRV_CLOUD_URL=' .env | cut -d= -f2-)."
