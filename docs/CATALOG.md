# AD / Windows Domain Services — каталог CVE 2025–2026

Всего: **200** CVE. По компонентам: AD DS — 35, Kerberos — 37, Netlogon — 9, AD CS — 11, AD FS — 26, LDAP — 12, NTLM — 13, Group Policy — 5, Domain Controller — 1, SMB — 51.
В CISA KEV: **3**; CVSS >= 9.0: **6**; unauth network RCE: **15**; с выделенным публичным PoC: **20**.

Полное описание каждого CVE — `docs/cves/<CVE>.md`.

## Приоритет 1 — CISA KEV

| CVE | Дата | Компонент | CVSS | Влияние | Условия | KEV | PoC |
|---|---|---|---|---|---|---|---|
| [CVE-2026-56155](cves/CVE-2026-56155.md) | 2026-07-14 | AD FS | 7.8 | EoP | auth/local | да |  |
| [CVE-2025-33073](cves/CVE-2025-33073.md) | 2025-06-10 | SMB | 8.8 | EoP | auth/network | да | да |
| [CVE-2025-24054](cves/CVE-2025-24054.md) | 2025-03-11 | NTLM | 6.5 | Spoofing | unauth/network | да |  |

## Приоритет 2 — CVSS >= 9.0

| CVE | Дата | Компонент | CVSS | Влияние | Условия | KEV | PoC |
|---|---|---|---|---|---|---|---|
| [CVE-2026-85844](cves/CVE-2026-85844.md) | 2026-11-10 | Kerberos | 9.8 | EoP | unauth/network |  |  |
| [CVE-2026-119958](cves/CVE-2026-119958.md) | 2026-11-10 | LDAP | 9.8 | RCE | unauth/network |  | да |
| [CVE-2026-96252](cves/CVE-2026-96252.md) | 2026-10-13 | AD FS | 9.1 | Spoofing | unauth/network |  |  |
| [CVE-2026-72982](cves/CVE-2026-72982.md) | 2026-09-08 | Netlogon | 9.8 | RCE | unauth/network |  |  |
| [CVE-2026-41089](cves/CVE-2026-41089.md) | 2026-05-12 | Netlogon | 9.8 | RCE | unauth/network |  | да |
| [CVE-2025-21311](cves/CVE-2025-21311.md) | 2025-01-14 | NTLM | 9.8 | Other | unknown/unknown |  |  |

## Приоритет 3 — неаутентифицированный RCE по сети

| CVE | Дата | Компонент | CVSS | Влияние | Условия | KEV | PoC |
|---|---|---|---|---|---|---|---|
| [CVE-2026-119958](cves/CVE-2026-119958.md) | 2026-11-10 | LDAP | 9.8 | RCE | unauth/network |  | да |
| [CVE-2026-70229](cves/CVE-2026-70229.md) | 2026-10-13 | AD DS | 8.1 | RCE | unauth/network |  | да |
| [CVE-2026-72982](cves/CVE-2026-72982.md) | 2026-09-08 | Netlogon | 9.8 | RCE | unauth/network |  |  |
| [CVE-2026-72936](cves/CVE-2026-72936.md) | 2026-09-08 | SMB | 8.1 | RCE | unauth/network |  |  |
| [CVE-2026-69546](cves/CVE-2026-69546.md) | 2026-09-08 | AD DS | 8.1 | RCE | unauth/network |  |  |
| [CVE-2026-69524](cves/CVE-2026-69524.md) | 2026-09-08 | AD DS | 8.1 | RCE | unauth/network |  |  |
| [CVE-2026-62795](cves/CVE-2026-62795.md) | 2026-08-11 | LDAP | 8.8 | RCE | unauth/network |  |  |
| [CVE-2026-62785](cves/CVE-2026-62785.md) | 2026-08-11 | LDAP | 8.8 | RCE | unauth/network |  |  |
| [CVE-2026-49179](cves/CVE-2026-49179.md) | 2026-08-11 | AD DS | 8.8 | RCE | unauth/network |  | да |
| [CVE-2026-57089](cves/CVE-2026-57089.md) | 2026-07-14 | SMB | 7.5 | RCE | unauth/network |  |  |
| [CVE-2026-49164](cves/CVE-2026-49164.md) | 2026-07-14 | AD DS | 8.1 | RCE | unauth/network |  |  |
| [CVE-2026-41089](cves/CVE-2026-41089.md) | 2026-05-12 | Netlogon | 9.8 | RCE | unauth/network |  | да |
| [CVE-2025-50169](cves/CVE-2025-50169.md) | 2025-08-12 | SMB | 7.5 | RCE | unauth/network |  |  |
| [CVE-2025-26670](cves/CVE-2025-26670.md) | 2025-04-08 | LDAP | 8.1 | RCE | unauth/network |  |  |
| [CVE-2025-26663](cves/CVE-2025-26663.md) | 2025-04-08 | LDAP | 8.1 | RCE | unauth/network |  |  |

## CVE с выделенными публичными PoC-репозиториями

| CVE | Дата | Компонент | CVSS | Влияние | Условия | KEV | PoC |
|---|---|---|---|---|---|---|---|
| [CVE-2026-119958](cves/CVE-2026-119958.md) | 2026-11-10 | LDAP | 9.8 | RCE | unauth/network |  | да |
| [CVE-2026-119948](cves/CVE-2026-119948.md) | 2026-11-10 | AD DS | 7.5 | RCE | auth/network |  | да |
| [CVE-2026-118148](cves/CVE-2026-118148.md) | 2026-11-10 | AD DS | 8.8 | EoP | auth/network |  | да |
| [CVE-2026-96222](cves/CVE-2026-96222.md) | 2026-10-13 | AD FS | 7.4 | Spoofing | unauth/network |  | да |
| [CVE-2026-70229](cves/CVE-2026-70229.md) | 2026-10-13 | AD DS | 8.1 | RCE | unauth/network |  | да |
| [CVE-2026-49179](cves/CVE-2026-49179.md) | 2026-08-11 | AD DS | 8.8 | RCE | unauth/network |  | да |
| [CVE-2026-54121](cves/CVE-2026-54121.md) | 2026-07-14 | AD CS | 8.8 | EoP | auth/network |  | да |
| [CVE-2026-41089](cves/CVE-2026-41089.md) | 2026-05-12 | Netlogon | 9.8 | RCE | unauth/network |  | да |
| [CVE-2026-33826](cves/CVE-2026-33826.md) | 2026-04-14 | AD DS | 8.0 | RCE | auth/adjacent |  | да |
| [CVE-2026-27912](cves/CVE-2026-27912.md) | 2026-04-14 | Kerberos | 8.0 | EoP | auth/adjacent |  | да |
| [CVE-2026-26128](cves/CVE-2026-26128.md) | 2026-03-10 | SMB | 7.8 | EoP | auth/local |  | да |
| [CVE-2026-25177](cves/CVE-2026-25177.md) | 2026-03-10 | AD DS | 8.8 | EoP | auth/network |  | да |
| [CVE-2026-24294](cves/CVE-2026-24294.md) | 2026-03-10 | SMB | 7.8 | EoP | auth/local |  | да |
| [CVE-2025-59284](cves/CVE-2025-59284.md) | 2025-10-14 | NTLM | 3.3 | Spoofing | unauth/local |  | да |
| [CVE-2025-54918](cves/CVE-2025-54918.md) | 2025-09-09 | NTLM | 8.8 | EoP | auth/network |  | да |
| [CVE-2025-53779](cves/CVE-2025-53779.md) | 2025-08-12 | Kerberos | 7.2 | EoP | auth/network |  | да |
| [CVE-2025-33073](cves/CVE-2025-33073.md) | 2025-06-10 | SMB | 8.8 | EoP | auth/network | да | да |
| [CVE-2025-29810](cves/CVE-2025-29810.md) | 2025-04-08 | AD DS | 7.5 | EoP | auth/network |  | да |
| [CVE-2025-27740](cves/CVE-2025-27740.md) | 2025-04-08 | AD CS | 8.8 | EoP | auth/network |  | да |
| [CVE-2025-21293](cves/CVE-2025-21293.md) | 2025-01-14 | AD DS | 8.8 | Other | unknown/unknown |  | да |

