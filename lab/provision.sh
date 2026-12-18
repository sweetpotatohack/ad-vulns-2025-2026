#!/usr/bin/env bash
# Provision a lightweight Samba AD DC for the lab (LDAP/Kerberos/SMB/DNS).
set -euo pipefail
REALM="${REALM:-CORP.LOCAL}"
DOMAIN="${DOMAIN:-CORP}"
ADMIN_PASS="${ADMIN_PASS:-Passw0rd!123}"
FQDN="dc.${REALM,,}"

# Make the DC FQDN resolvable locally.
if ! grep -q "$FQDN" /etc/hosts; then
  echo "127.0.0.1 $FQDN dc" >> /etc/hosts
fi

if [ ! -f /var/lib/samba/private/sam.ldb ]; then
  echo "[*] provisioning Samba AD DC realm=$REALM domain=$DOMAIN ..."
  rm -rf /var/lib/samba/* /var/cache/samba/* /etc/samba/smb.conf 2>/dev/null || true
  samba-tool domain provision \
    --realm="$REALM" --domain="$DOMAIN" \
    --server-role=dc --adminpass="$ADMIN_PASS" \
    --dns-backend=SAMBA_INTERNAL \
    --option="dns forwarder=1.1.1.1" \
    --option="ldap server require strong auth = no" \
    --option="server min protocol = SMB2_02" \
    --option="log level = 0"
  # Lab-only: allow simple LDAP binds without TLS (does not apply to production).
  if ! grep -q "ldap server require strong auth" /etc/samba/smb.conf; then
    sed -i '/^\[global\]/a \\tldap server require strong auth = no' /etc/samba/smb.conf
  fi
  # Test users (ordinary domain accounts).
  for u in alice bob carol; do
    samba-tool user create "$u" 'UserPass!234' >/dev/null 2>&1 || true
  done
  # Add an SPN to alice so Kerberoasting tools have something to see.
  samba-tool spn add HTTP/web.corp.local alice >/dev/null 2>&1 || true
  echo "[*] users: alice, bob, carol (password UserPass!234), admin: Administrator / $ADMIN_PASS"
fi

cp -f /var/lib/samba/private/krb5.conf /etc/krb5.conf
echo "[*] starting samba (AD DC) ..."
exec samba -i --no-process-group
