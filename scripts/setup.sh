#!/bin/sh
# Writes .env with random secrets for the demo. Keeps an existing file.
set -eu
cd "$(dirname "$0")/.."
if [ -e .env ]; then
  echo ".env already exists, so nothing was changed"
  exit 0
fi
umask 077
cat > .env <<EOF
POSTGRES_PASSWORD=$(openssl rand -hex 24)
KEYCLOAK_ADMIN_PASSWORD=$(openssl rand -hex 24)
MCPGW_ENCRYPTION_KEYS=$(openssl rand -base64 32 | tr '+/' '-_')
DEMO_CREDENTIAL="Bearer $(openssl rand -hex 24)"
EOF
echo "Wrote .env"
