#!/usr/bin/env python3
"""Lightweight AD lab surface check (run inside the attacker container).

Checks the reachable AD-compatible surface of the Samba AD DC lab:
ports, LDAP rootDSE/bind/search, SMB shares, Kerberos kinit, Kerberoastable
accounts. Maps the observed surface to the CVE components in the catalog.

Important: Samba AD DC is NOT Windows AD and is NOT vulnerable to the
Microsoft CVEs from the catalog. This script validates recon/tooling and the
lab, not Microsoft-specific exploits.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import socket
import subprocess
import sys


def run(cmd, input_text=None, timeout=30):
    try:
        p = subprocess.run(cmd, input=input_text, capture_output=True,
                           text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as e:  # noqa: BLE001
        return 1, str(e)


def port_open(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return True
    except OSError:
        return False


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dc", default="dc.corp.local")
    ap.add_argument("--domain", default="CORP.LOCAL")
    ap.add_argument("--user", default="alice")
    ap.add_argument("--password", default="UserPass!234")
    ap.add_argument("--json", help="write JSON report to path")
    a = ap.parse_args(argv)

    try:
        dc_ip = socket.gethostbyname(a.dc)
    except OSError as e:
        print(f"[-] cannot resolve {a.dc}: {e}", file=sys.stderr)
        return 1

    res: dict = {
        "lab": "Samba AD DC (lightweight AD-compatible, NOT Windows AD)",
        "dc": a.dc, "dc_ip": dc_ip, "domain": a.domain,
        "ports": {str(p): port_open(dc_ip, p) for p in (389, 445, 88, 53)},
    }

    # --- DNS SRV ---
    dns = {}
    for name, q in (("ldap", f"_ldap._tcp.dc._msdcs.{a.domain}"),
                    ("kerberos", f"_kerberos._tcp.dc._msdcs.{a.domain}")):
        rc, out = run(["dig", "+short", "SRV", q])
        dns[name] = [ln.strip() for ln in out.splitlines() if ln.strip()]
    res["dns_srv"] = dns

    # --- LDAP rootDSE ---
    rc, out = run(["ldapsearch", "-x", "-LLL", "-H", f"ldap://{a.dc}", "-s", "base",
                   "-b", "", "(objectClass=*)", "namingContexts", "defaultNamingContext",
                   "supportedLDAPVersion", "supportedSASLMechanisms"])
    rootdse: dict = {}
    for ln in out.splitlines():
        if ": " in ln and not ln.startswith("#"):
            k, v = ln.split(": ", 1)
            rootdse.setdefault(k, []).append(v)
    res["ldap_rootdse"] = rootdse
    base = (rootdse.get("defaultNamingContext") or ["DC=corp,DC=local"])[0]

    # --- anonymous search on base ---
    rc_anon, out_anon = run(["ldapsearch", "-x", "-LLL", "-H", f"ldap://{a.dc}",
                             "-b", base, "-s", "base", "(objectClass=*)", "dn"])
    res["ldap_anonymous_base_search"] = {
        "ok": rc_anon == 0 and "dn:" in out_anon,
        "detail": out_anon.strip().splitlines()[-1][:160] if out_anon.strip() else "",
    }

    # --- simple bind without TLS ---
    rc_bind, out_bind = run(["ldapsearch", "-x", "-LLL", "-H", f"ldap://{a.dc}",
                             "-D", f"{a.user}@{a.domain}", "-w", a.password,
                             "-b", base, "-s", "base", "(objectClass=*)", "dn"])
    res["ldap_simple_bind_without_tls"] = {
        "ok": rc_bind == 0,
        "detail": ("bind ok (lab allows plain simple bind)" if rc_bind == 0
                   else out_bind.strip()[:160]),
    }

    # --- user search as ordinary user ---
    rc_u, out_u = run(["ldapsearch", "-x", "-LLL", "-H", f"ldap://{a.dc}",
                       "-D", f"{a.user}@{a.domain}", "-w", a.password,
                       "-b", base, "-s", "sub", "(objectClass=user)", "sAMAccountName"])
    users = [ln.split(": ", 1)[1] for ln in out_u.splitlines()
             if ln.lower().startswith("samaccountname: ")]
    res["ldap_user_search"] = {"ok": rc_u == 0, "count": len(users),
                               "sample": users[:10]}

    # --- SMB ---
    rc_s, out_s = run(["smbclient", "-L", f"//{a.dc}",
                       "-U", f"{a.domain.split('.')[0]}\\{a.user}%{a.password}"])
    shares = re.findall(r"^\s+(\S+)\s+(Disk|IPC)\s", out_s, re.M)
    res["smb"] = {
        "reachable": "Sharename" in out_s,
        "shares": [{"name": n, "type": t} for n, t in shares][:10],
        "smb1_disabled": "SMB1 disabled" in out_s,
    }

    # --- Kerberos kinit ---
    rc_k, out_k = run(["kinit", f"{a.user}@{a.domain}"], input_text=a.password + "\n")
    rc_kl, out_kl = run(["klist"])
    res["kerberos"] = {
        "kinit_ok": rc_k == 0,
        "ticket": next((ln.strip() for ln in out_kl.splitlines()
                        if "krbtgt" in ln), ""),
        "detail": out_k.strip()[:160],
    }

    # --- Kerberoastable accounts (public SPNs) ---
    rc_spn, out_spn = run(["GetUserSPNs.py", f"{a.domain}/{a.user}:{a.password}",
                           "-dc-ip", dc_ip])
    spns = []
    for ln in out_spn.splitlines():
        m = re.match(r"^(\S+/\S+)\s+(\S+)\s+", ln.strip())
        if m:
            spns.append({"spn": m.group(1), "account": m.group(2)})
    res["kerberoastable"] = spns

    # --- map surface to catalog components ---
    cat_path = pathlib.Path("/opt/lab/data/ad_cves_2025_2026.json")
    comp_counts: dict[str, int] = {}
    if cat_path.exists():
        for r in json.loads(cat_path.read_text()):
            comp_counts[r["component"]] = comp_counts.get(r["component"], 0) + 1
    res["catalog_component_counts"] = comp_counts

    res["notes"] = [
        "Samba AD DC is an AD-compatible implementation; Microsoft CVE exploits "
        "(AD DS/Kerberos/Netlogon/LDAP/SMB/AD CS/AD FS/GPO) are Windows-specific and "
        "are NOT reproduced by this lab.",
        "This lab is for AD recon/tooling practice and for validating the catalog "
        "recon steps (docs/RECON.md) and scripts/ad_inventory.ps1 flow.",
        "Components AD CS, AD FS, Group Policy, Domain Controller-specific and "
        "Microsoft LDAP are not part of this lightweight lab (Samba has no AD CS/AD FS).",
    ]

    # --- output ---
    print("=== AD light lab surface check ===")
    print(f"DC: {a.dc} ({dc_ip})  domain: {a.domain}")
    print(f"ports: " + " ".join(f"{p}={'open' if v else 'closed'}"
                               for p, v in res["ports"].items()))
    print(f"DNS SRV ldap: {dns.get('ldap')}  kerberos: {dns.get('kerberos')}")
    print(f"LDAP rootDSE namingContexts: {rootdse.get('namingContexts')}")
    print(f"LDAP simple bind without TLS: {res['ldap_simple_bind_without_tls']['ok']}")
    print(f"LDAP anonymous base search: {res['ldap_anonymous_base_search']['ok']}")
    print(f"LDAP user search: ok={res['ldap_user_search']['ok']} "
          f"count={res['ldap_user_search']['count']} sample={res['ldap_user_search']['sample']}")
    print(f"SMB: reachable={res['smb']['reachable']} smb1_disabled={res['smb']['smb1_disabled']} "
          f"shares={[s['name'] for s in res['smb']['shares']]}")
    print(f"Kerberos kinit: {res['kerberos']['kinit_ok']}  ticket: {res['kerberos']['ticket']}")
    print(f"Kerberoastable: {spns}")
    print("Catalog components: " + ", ".join(f"{k}={v}" for k, v in sorted(comp_counts.items())))
    for n in res["notes"]:
        print("NOTE:", n)

    if a.json:
        pathlib.Path(a.json).write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n")
        print(f"[+] JSON: {a.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
