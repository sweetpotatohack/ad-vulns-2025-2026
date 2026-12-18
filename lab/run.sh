#!/usr/bin/env bash
# Start the lightweight Samba AD DC lab and run the surface check.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
cd "$ROOT"

docker compose -f lab/docker-compose.yml up -d --build
echo "[*] waiting for LDAP on dc.corp.local ..."
ready=0
for _ in $(seq 1 90); do
  if docker exec ad-light-attacker ldapsearch -x -LLL -H ldap://dc.corp.local \
       -s base -b "" namingContexts >/dev/null 2>&1; then
    ready=1; break
  fi
  sleep 2
done
if [ "$ready" != "1" ]; then
  echo "[-] DC did not become ready; see: docker compose -f lab/docker-compose.yml logs dc" >&2
  exit 1
fi
docker exec ad-light-attacker python3 /opt/lab/checks/ad_surface_check.py "$@"
