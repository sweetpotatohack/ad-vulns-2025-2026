# AD / Windows Domain Services — CVE 2025–2026

Всего: **200** CVE по Microsoft-компонентам AD (снимок NVD 2026-12-17).

По компонентам: AD DS=35, Kerberos=37, Netlogon=9, AD CS=11, AD FS=26, LDAP=12, NTLM=13, Group Policy=5, Domain Controller=1, SMB=51.

В CISA KEV: CVE-2026-56155, CVE-2025-33073, CVE-2025-24054.


## AD DS (35)

| CVE | Дата | CVSS | Влияние | Аутентификация | KEV | Описание |
|---|---|---|---|---|---|---|
| [CVE-2026-123387](https://nvd.nist.gov/vuln/detail/CVE-2026-123387) | 2026-11-10 | 8.0 | EoP | auth/network |  | Improper neutralization of special elements used in a command ('command injection') in Windows Active Directory allows an authorized attacke |
| [CVE-2026-119948](https://nvd.nist.gov/vuln/detail/CVE-2026-119948) | 2026-11-10 | 7.5 | RCE | auth/network |  | Stack-based buffer overflow in Windows Active Directory allows an authorized attacker to execute code over a network. |
| [CVE-2026-118735](https://nvd.nist.gov/vuln/detail/CVE-2026-118735) | 2026-11-10 | 7.5 | EoP | auth/network |  | Weak authentication in Active Directory Domain Services allows an authorized attacker to elevate privileges over a network. |
| [CVE-2026-118148](https://nvd.nist.gov/vuln/detail/CVE-2026-118148) | 2026-11-10 | 8.8 | EoP | auth/network |  | Incorrect authorization in Active Directory Domain Services allows an authorized attacker to elevate privileges over a network. |
| [CVE-2026-118146](https://nvd.nist.gov/vuln/detail/CVE-2026-118146) | 2026-11-10 | 8.8 | RCE | auth/network |  | Incorrect authorization in Active Directory Domain Services allows an authorized attacker to execute code over a network. |
| [CVE-2026-105568](https://nvd.nist.gov/vuln/detail/CVE-2026-105568) | 2026-11-10 | 6.5 | DoS | auth/network |  | Out-of-bounds read in Active Directory Domain Services allows an authorized attacker to deny service over a network. |
| [CVE-2026-105559](https://nvd.nist.gov/vuln/detail/CVE-2026-105559) | 2026-11-10 | 6.5 | DoS | auth/network |  | No cwe for this issue in Windows Active Directory allows an authorized attacker to deny service over a network. |
| [CVE-2026-88165](https://nvd.nist.gov/vuln/detail/CVE-2026-88165) | 2026-10-13 | 8.8 | RCE | auth/network |  | Out-of-bounds write in Active Directory Domain Services allows an authorized attacker to execute code over a network. |
| [CVE-2026-83667](https://nvd.nist.gov/vuln/detail/CVE-2026-83667) | 2026-10-13 | 6.5 | DoS | auth/network |  | Out-of-bounds read in Active Directory Domain Services allows an authorized attacker to deny service over a network. |
| [CVE-2026-83648](https://nvd.nist.gov/vuln/detail/CVE-2026-83648) | 2026-10-13 | 6.5 | DoS | auth/network |  | Null pointer dereference in Active Directory Domain Services allows an authorized attacker to deny service over a network. |
| [CVE-2026-83647](https://nvd.nist.gov/vuln/detail/CVE-2026-83647) | 2026-10-13 | 7.5 | DoS | unauth/network |  | Out-of-bounds read in Active Directory Domain Services allows an unauthorized attacker to deny service over a network. |
| [CVE-2026-70229](https://nvd.nist.gov/vuln/detail/CVE-2026-70229) | 2026-10-13 | 8.1 | RCE | unauth/network |  | Incorrect authorization in Active Directory Domain Services allows an unauthorized attacker to execute code over a network. |
| [CVE-2026-69809](https://nvd.nist.gov/vuln/detail/CVE-2026-69809) | 2026-09-08 | 7.5 | DoS | unauth/network |  | Missing release of memory after effective lifetime in Active Directory Domain Services allows an unauthorized attacker to deny service over  |
| [CVE-2026-69546](https://nvd.nist.gov/vuln/detail/CVE-2026-69546) | 2026-09-08 | 8.1 | RCE | unauth/network |  | Use after free in Active Directory Domain Services allows an unauthorized attacker to execute code over a network. |
| [CVE-2026-69524](https://nvd.nist.gov/vuln/detail/CVE-2026-69524) | 2026-09-08 | 8.1 | RCE | unauth/network |  | Use after free in Active Directory Domain Services allows an unauthorized attacker to execute code over a network. |
| [CVE-2026-69359](https://nvd.nist.gov/vuln/detail/CVE-2026-69359) | 2026-09-08 | 7.8 | EoP | auth/local |  | Heap-based buffer overflow in Active Directory Domain Services allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-62813](https://nvd.nist.gov/vuln/detail/CVE-2026-62813) | 2026-09-08 | 7.5 | RCE | auth/network |  | Use after free in Active Directory Domain Services allows an authorized attacker to execute code over a network. |
| [CVE-2026-62762](https://nvd.nist.gov/vuln/detail/CVE-2026-62762) | 2026-09-08 | 6.5 | DoS | auth/network |  | Null pointer dereference in Active Directory Domain Services allows an authorized attacker to deny service over a network. |
| [CVE-2026-65777](https://nvd.nist.gov/vuln/detail/CVE-2026-65777) | 2026-08-11 | 5.3 | Bypass | auth/network |  | Inadequate encryption strength in Windows Active Directory allows an authorized attacker to bypass a security feature over a network. |
| [CVE-2026-49179](https://nvd.nist.gov/vuln/detail/CVE-2026-49179) | 2026-08-11 | 8.8 | RCE | unauth/network |  | Improper neutralization of special elements used in a command ('command injection') in Windows Active Directory allows an unauthorized attac |
| [CVE-2026-57976](https://nvd.nist.gov/vuln/detail/CVE-2026-57976) | 2026-07-14 | 6.5 | DoS | auth/network |  | Null pointer dereference in Active Directory Domain Services allows an authorized attacker to deny service over a network. |
| [CVE-2026-55001](https://nvd.nist.gov/vuln/detail/CVE-2026-55001) | 2026-07-14 | 7.8 | EoP | auth/local |  | Improper certificate validation in Windows Active Directory allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-54119](https://nvd.nist.gov/vuln/detail/CVE-2026-54119) | 2026-07-14 | 7.5 | DoS | unauth/network |  | Loop with unreachable exit condition ('infinite loop') in Windows Active Directory allows an unauthorized attacker to deny service over a ne |
| [CVE-2026-54115](https://nvd.nist.gov/vuln/detail/CVE-2026-54115) | 2026-07-14 | 7.8 | EoP | auth/local |  | Integer overflow or wraparound in Windows Active Directory allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-50682](https://nvd.nist.gov/vuln/detail/CVE-2026-50682) | 2026-07-14 | 7.1 | DoS | auth/network |  | Out-of-bounds read in Windows Active Directory allows an authorized attacker to deny service over a network. |
| [CVE-2026-50366](https://nvd.nist.gov/vuln/detail/CVE-2026-50366) | 2026-07-14 | 6.5 | DoS | auth/network |  | Null pointer dereference in Active Directory Domain Services allows an authorized attacker to deny service over a network. |
| [CVE-2026-49178](https://nvd.nist.gov/vuln/detail/CVE-2026-49178) | 2026-07-14 | 8.8 | RCE | auth/network |  | Heap-based buffer overflow in Active Directory Domain Services allows an authorized attacker to execute code over a network. |
| [CVE-2026-49164](https://nvd.nist.gov/vuln/detail/CVE-2026-49164) | 2026-07-14 | 8.1 | RCE | unauth/network |  | Heap-based buffer overflow in Active Directory Domain Services allows an unauthorized attacker to execute code over a network. |
| [CVE-2026-45648](https://nvd.nist.gov/vuln/detail/CVE-2026-45648) | 2026-06-09 | 8.8 | RCE | auth/network |  | Stack-based buffer overflow in Active Directory Domain Services allows an authorized attacker to execute code over a network. |
| [CVE-2026-33826](https://nvd.nist.gov/vuln/detail/CVE-2026-33826) | 2026-04-14 | 8.0 | RCE | auth/adjacent |  | Improper input validation in Windows Active Directory allows an authorized attacker to execute code over an adjacent network. |
| [CVE-2026-32072](https://nvd.nist.gov/vuln/detail/CVE-2026-32072) | 2026-04-14 | 6.2 | Spoofing | unauth/local |  | Improper authentication in Windows Active Directory allows an unauthorized attacker to perform spoofing locally. |
| [CVE-2026-25177](https://nvd.nist.gov/vuln/detail/CVE-2026-25177) | 2026-03-10 | 8.8 | EoP | auth/network |  | Improper restriction of names for files and other resources in Active Directory Domain Services allows an authorized attacker to elevate pri |
| [CVE-2025-29810](https://nvd.nist.gov/vuln/detail/CVE-2025-29810) | 2025-04-08 | 7.5 | EoP | auth/network |  | Improper access control in Active Directory Domain Services allows an authorized attacker to elevate privileges over a network. |
| [CVE-2025-21351](https://nvd.nist.gov/vuln/detail/CVE-2025-21351) | 2025-02-11 | 7.5 | Other | unknown/unknown |  | Windows Active Directory Domain Services API Denial of Service Vulnerability |
| [CVE-2025-21293](https://nvd.nist.gov/vuln/detail/CVE-2025-21293) | 2025-01-14 | 8.8 | Other | unknown/unknown |  | Active Directory Domain Services Elevation of Privilege Vulnerability |

## Kerberos (37)

| CVE | Дата | CVSS | Влияние | Аутентификация | KEV | Описание |
|---|---|---|---|---|---|---|
| [CVE-2026-119926](https://nvd.nist.gov/vuln/detail/CVE-2026-119926) | 2026-12-08 | 6.5 | DoS | auth/network |  | Out-of-bounds read in Windows Kerberos allows an authorized attacker to deny service over a network. |
| [CVE-2026-96082](https://nvd.nist.gov/vuln/detail/CVE-2026-96082) | 2026-11-10 | 6.5 | DoS | auth/network |  | Out-of-bounds read in Windows Kerberos allows an authorized attacker to deny service over a network. |
| [CVE-2026-85844](https://nvd.nist.gov/vuln/detail/CVE-2026-85844) | 2026-11-10 | 9.8 | EoP | unauth/network |  | Authentication bypass using an alternate path or channel in Windows Kerberos allows an unauthorized attacker to elevate privileges over a ne |
| [CVE-2026-70240](https://nvd.nist.gov/vuln/detail/CVE-2026-70240) | 2026-11-10 | 7.5 | DoS | unauth/network |  | Missing release of memory after effective lifetime in Windows Kerberos allows an unauthorized attacker to deny service over a network. |
| [CVE-2026-122164](https://nvd.nist.gov/vuln/detail/CVE-2026-122164) | 2026-11-10 | 8.0 | EoP | auth/network |  | Weak authentication in Windows Kerberos allows an authorized attacker to elevate privileges over a network. |
| [CVE-2026-119940](https://nvd.nist.gov/vuln/detail/CVE-2026-119940) | 2026-11-10 | 6.5 | DoS | auth/network |  | Integer overflow or wraparound in Windows Kerberos allows an authorized attacker to deny service over a network. |
| [CVE-2026-119847](https://nvd.nist.gov/vuln/detail/CVE-2026-119847) | 2026-11-10 | 7.8 | EoP | auth/local |  | Heap-based buffer overflow in Windows Kerberos allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-83720](https://nvd.nist.gov/vuln/detail/CVE-2026-83720) | 2026-10-13 | 7.0 | EoP | auth/local |  | Use after free in Windows Kerberos allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-70241](https://nvd.nist.gov/vuln/detail/CVE-2026-70241) | 2026-10-13 | 7.0 | EoP | auth/local |  | Use after free in Windows Kerberos allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-70064](https://nvd.nist.gov/vuln/detail/CVE-2026-70064) | 2026-10-13 | 7.8 | EoP | auth/local |  | Integer underflow (wrap or wraparound) in Windows Kerberos allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-108132](https://nvd.nist.gov/vuln/detail/CVE-2026-108132) | 2026-10-13 | 7.0 | EoP | auth/local |  | Double free in Windows Kerberos allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-69822](https://nvd.nist.gov/vuln/detail/CVE-2026-69822) | 2026-09-08 | 7.8 | EoP | auth/local |  | Numeric truncation error in Windows Kerberos allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-69760](https://nvd.nist.gov/vuln/detail/CVE-2026-69760) | 2026-09-08 | 7.5 | DoS | unauth/network |  | Out-of-bounds read in Windows Kerberos allows an unauthorized attacker to deny service over a network. |
| [CVE-2026-69744](https://nvd.nist.gov/vuln/detail/CVE-2026-69744) | 2026-09-08 | 7.5 | DoS | unauth/network |  | Null pointer dereference in Windows Kerberos allows an unauthorized attacker to deny service over a network. |
| [CVE-2026-69685](https://nvd.nist.gov/vuln/detail/CVE-2026-69685) | 2026-09-08 | 7.8 | EoP | auth/local |  | Heap-based buffer overflow in Windows Kerberos allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-69676](https://nvd.nist.gov/vuln/detail/CVE-2026-69676) | 2026-09-08 | 8.8 | RCE | auth/network |  | Authentication bypass by capture-replay in Windows Kerberos allows an authorized attacker to execute code over a network. |
| [CVE-2026-62773](https://nvd.nist.gov/vuln/detail/CVE-2026-62773) | 2026-08-11 | 7.0 | EoP | auth/local |  | Use after free in Windows Kerberos allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-62766](https://nvd.nist.gov/vuln/detail/CVE-2026-62766) | 2026-08-11 | 7.0 | EoP | auth/local |  | Double free in Windows Kerberos allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-62754](https://nvd.nist.gov/vuln/detail/CVE-2026-62754) | 2026-08-11 | 7.8 | EoP | auth/local |  | Heap-based buffer overflow in Windows Kerberos allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-62752](https://nvd.nist.gov/vuln/detail/CVE-2026-62752) | 2026-08-11 | 7.8 | EoP | auth/local |  | Heap-based buffer overflow in Windows Kerberos allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-47288](https://nvd.nist.gov/vuln/detail/CVE-2026-47288) | 2026-06-09 | 7.1 | RCE | auth/adjacent |  | Integer overflow or wraparound in Windows Kerberos allows an authorized attacker to execute code over an adjacent network. |
| [CVE-2026-42914](https://nvd.nist.gov/vuln/detail/CVE-2026-42914) | 2026-06-09 | 5.3 | DoS | auth/network |  | Out-of-bounds read in Windows Kerberos allows an authorized attacker to deny service over a network. |
| [CVE-2026-42903](https://nvd.nist.gov/vuln/detail/CVE-2026-42903) | 2026-06-09 | 6.5 | DoS | auth/network |  | Null pointer dereference in Windows Kerberos allows an authorized attacker to deny service over a network. |
| [CVE-2026-27912](https://nvd.nist.gov/vuln/detail/CVE-2026-27912) | 2026-04-14 | 8.0 | EoP | auth/adjacent |  | Improper authorization in Windows Kerberos allows an authorized attacker to elevate privileges over an adjacent network. |
| [CVE-2026-24297](https://nvd.nist.gov/vuln/detail/CVE-2026-24297) | 2026-03-10 | 6.5 | Bypass | unauth/network |  | Concurrent execution using shared resource with improper synchronization ('race condition') in Windows Kerberos allows an unauthorized attac |
| [CVE-2026-20849](https://nvd.nist.gov/vuln/detail/CVE-2026-20849) | 2026-01-13 | 7.5 | EoP | auth/network |  | Reliance on untrusted inputs in a security decision in Windows Kerberos allows an authorized attacker to elevate privileges over a network. |
| [CVE-2026-20833](https://nvd.nist.gov/vuln/detail/CVE-2026-20833) | 2026-01-13 | 5.5 | Info Disclosure | auth/local |  | Use of a broken or risky cryptographic algorithm in Windows Kerberos allows an authorized attacker to disclose information locally. |
| [CVE-2025-60704](https://nvd.nist.gov/vuln/detail/CVE-2025-60704) | 2025-11-11 | 7.5 | EoP | unauth/network |  | Missing cryptographic step in Windows Kerberos allows an unauthorized attacker to elevate privileges over a network. |
| [CVE-2025-53779](https://nvd.nist.gov/vuln/detail/CVE-2025-53779) | 2025-08-12 | 7.2 | EoP | auth/network |  | Relative path traversal in Windows Kerberos allows an authorized attacker to elevate privileges over a network. |
| [CVE-2025-47978](https://nvd.nist.gov/vuln/detail/CVE-2025-47978) | 2025-07-08 | 6.5 | DoS | auth/network |  | Out-of-bounds read in Windows Kerberos allows an authorized attacker to deny service over a network. |
| [CVE-2025-29809](https://nvd.nist.gov/vuln/detail/CVE-2025-29809) | 2025-04-08 | 7.1 | Bypass | auth/local |  | Insecure storage of sensitive information in Windows Kerberos allows an authorized attacker to bypass a security feature locally. |
| [CVE-2025-27479](https://nvd.nist.gov/vuln/detail/CVE-2025-27479) | 2025-04-08 | 7.5 | DoS | unauth/network |  | Insufficient resource pool in Windows Kerberos allows an unauthorized attacker to deny service over a network. |
| [CVE-2025-26647](https://nvd.nist.gov/vuln/detail/CVE-2025-26647) | 2025-04-08 | 8.8 | EoP | auth/network |  | Improper input validation in Windows Kerberos allows an authorized attacker to elevate privileges over a network. |
| [CVE-2025-21350](https://nvd.nist.gov/vuln/detail/CVE-2025-21350) | 2025-02-11 | 5.9 | Other | unknown/unknown |  | Windows Kerberos Denial of Service Vulnerability |
| [CVE-2025-21299](https://nvd.nist.gov/vuln/detail/CVE-2025-21299) | 2025-01-14 | 7.1 | Other | unknown/unknown |  | Windows Kerberos Security Feature Bypass Vulnerability |
| [CVE-2025-21242](https://nvd.nist.gov/vuln/detail/CVE-2025-21242) | 2025-01-14 | 5.9 | Other | unknown/unknown |  | Windows Kerberos Information Disclosure Vulnerability |
| [CVE-2025-21218](https://nvd.nist.gov/vuln/detail/CVE-2025-21218) | 2025-01-14 | 7.5 | Other | unknown/unknown |  | Windows Kerberos Denial of Service Vulnerability |

## Netlogon (9)

| CVE | Дата | CVSS | Влияние | Аутентификация | KEV | Описание |
|---|---|---|---|---|---|---|
| [CVE-2026-70090](https://nvd.nist.gov/vuln/detail/CVE-2026-70090) | 2026-10-13 | 5.5 | Info Disclosure | auth/local |  | Use of uninitialized resource in Windows Netlogon allows an authorized attacker to disclose information locally. |
| [CVE-2026-70072](https://nvd.nist.gov/vuln/detail/CVE-2026-70072) | 2026-10-13 | 6.5 | DoS | auth/network |  | Allocation of resources without limits or throttling in Windows Netlogon allows an authorized attacker to deny service over a network. |
| [CVE-2026-70025](https://nvd.nist.gov/vuln/detail/CVE-2026-70025) | 2026-10-13 | 5.3 | DoS | auth/network |  | Use after free in Windows Netlogon allows an authorized attacker to deny service over a network. |
| [CVE-2026-72982](https://nvd.nist.gov/vuln/detail/CVE-2026-72982) | 2026-09-08 | 9.8 | RCE | unauth/network |  | Stack-based buffer overflow in Windows Netlogon allows an unauthorized attacker to execute code over a network. |
| [CVE-2026-62759](https://nvd.nist.gov/vuln/detail/CVE-2026-62759) | 2026-09-08 | 7.5 | Spoofing | unauth/adjacent |  | Authentication bypass by spoofing in Windows Netlogon allows an unauthorized attacker to perform spoofing over an adjacent network. |
| [CVE-2026-50500](https://nvd.nist.gov/vuln/detail/CVE-2026-50500) | 2026-07-14 | 7.5 | EoP | auth/network |  | Use after free in Windows Netlogon allows an authorized attacker to elevate privileges over a network. |
| [CVE-2026-41089](https://nvd.nist.gov/vuln/detail/CVE-2026-41089) | 2026-05-12 | 9.8 | RCE | unauth/network |  | Stack-based buffer overflow in Windows Netlogon allows an unauthorized attacker to execute code over a network. |
| [CVE-2025-49716](https://nvd.nist.gov/vuln/detail/CVE-2025-49716) | 2025-07-08 | 7.5 | DoS | unauth/network |  | Uncontrolled resource consumption in Windows Netlogon allows an unauthorized attacker to deny service over a network. |
| [CVE-2025-33070](https://nvd.nist.gov/vuln/detail/CVE-2025-33070) | 2025-06-10 | 8.1 | EoP | unauth/network |  | Use of uninitialized resource in Windows Netlogon allows an unauthorized attacker to elevate privileges over a network. |

## AD CS (11)

| CVE | Дата | CVSS | Влияние | Аутентификация | KEV | Описание |
|---|---|---|---|---|---|---|
| [CVE-2026-95884](https://nvd.nist.gov/vuln/detail/CVE-2026-95884) | 2026-11-10 | 5.3 | Info Disclosure | auth/network |  | Buffer over-read in Windows Active Directory Certificate Services allows an authorized attacker to disclose information over a network. |
| [CVE-2026-105590](https://nvd.nist.gov/vuln/detail/CVE-2026-105590) | 2026-11-10 | 5.3 | Bypass | auth/network |  | Improper certificate validation in Windows Active Directory Certificate Services allows an authorized attacker to bypass a security feature  |
| [CVE-2026-83666](https://nvd.nist.gov/vuln/detail/CVE-2026-83666) | 2026-10-13 | 7.0 | EoP | auth/local |  | Concurrent execution using shared resource with improper synchronization ('race condition') in Active Directory Certificate Services (AD CS) |
| [CVE-2026-69821](https://nvd.nist.gov/vuln/detail/CVE-2026-69821) | 2026-09-08 | 7.8 | EoP | auth/local |  | Improper encoding or escaping of output in Active Directory Certificate Services (AD CS) allows an authorized attacker to elevate privileges |
| [CVE-2026-69624](https://nvd.nist.gov/vuln/detail/CVE-2026-69624) | 2026-09-08 | 6.5 | Tampering | auth/network |  | Incomplete list of disallowed inputs in Active Directory Certificate Services (AD CS) allows an authorized attacker to perform tampering ove |
| [CVE-2026-69395](https://nvd.nist.gov/vuln/detail/CVE-2026-69395) | 2026-09-08 | 6.5 | Info Disclosure | auth/network |  | Use of externally-controlled format string in Active Directory Certificate Services (AD CS) allows an authorized attacker to disclose inform |
| [CVE-2026-62810](https://nvd.nist.gov/vuln/detail/CVE-2026-62810) | 2026-09-08 | 7.8 | EoP | auth/local |  | Heap-based buffer overflow in Active Directory Certificate Services (AD CS) allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-62818](https://nvd.nist.gov/vuln/detail/CVE-2026-62818) | 2026-08-11 | 8.8 | RCE | auth/network |  | Use after free in Active Directory Certificate Services (AD CS) allows an authorized attacker to execute code over a network. |
| [CVE-2026-54121](https://nvd.nist.gov/vuln/detail/CVE-2026-54121) | 2026-07-14 | 8.8 | EoP | auth/network |  | Improper authorization in Active Directory Certificate Services (AD CS) allows an authorized attacker to elevate privileges over a network. |
| [CVE-2025-29968](https://nvd.nist.gov/vuln/detail/CVE-2025-29968) | 2025-05-13 | 6.5 | DoS | auth/network |  | Improper input validation in Active Directory Certificate Services (AD CS) allows an authorized attacker to deny service over a network. |
| [CVE-2025-27740](https://nvd.nist.gov/vuln/detail/CVE-2025-27740) | 2025-04-08 | 8.8 | EoP | auth/network |  | Weak authentication in Windows Active Directory Certificate Services allows an authorized attacker to elevate privileges over a network. |

## AD FS (26)

| CVE | Дата | CVSS | Влияние | Аутентификация | KEV | Описание |
|---|---|---|---|---|---|---|
| [CVE-2026-97788](https://nvd.nist.gov/vuln/detail/CVE-2026-97788) | 2026-10-13 | 7.5 | Info Disclosure | unauth/network |  | Observable discrepancy in Active Directory Federation Services (AD FS) allows an unauthorized attacker to disclose information over a networ |
| [CVE-2026-96252](https://nvd.nist.gov/vuln/detail/CVE-2026-96252) | 2026-10-13 | 9.1 | Spoofing | unauth/network |  | Improper verification of cryptographic signature in Active Directory Federation Services (AD FS) allows an unauthorized attacker to perform  |
| [CVE-2026-96222](https://nvd.nist.gov/vuln/detail/CVE-2026-96222) | 2026-10-13 | 7.4 | Spoofing | unauth/network |  | Improper certificate validation in Active Directory Federation Services (AD FS) allows an unauthorized attacker to perform spoofing over a n |
| [CVE-2026-85324](https://nvd.nist.gov/vuln/detail/CVE-2026-85324) | 2026-10-13 | 7.5 | DoS | unauth/network |  | Memory allocation with excessive size value in Active Directory Federation Services (AD FS) allows an unauthorized attacker to deny service  |
| [CVE-2026-85321](https://nvd.nist.gov/vuln/detail/CVE-2026-85321) | 2026-10-13 | 7.5 | DoS | unauth/network |  | Allocation of resources without limits or throttling in Active Directory Federation Services (AD FS) allows an unauthorized attacker to deny |
| [CVE-2026-85319](https://nvd.nist.gov/vuln/detail/CVE-2026-85319) | 2026-10-13 | 7.5 | DoS | unauth/network |  | Allocation of resources without limits or throttling in Active Directory Federation Services (AD FS) allows an unauthorized attacker to deny |
| [CVE-2026-83674](https://nvd.nist.gov/vuln/detail/CVE-2026-83674) | 2026-10-13 | 8.1 | Spoofing | unauth/network |  | Weak authentication in Active Directory Federation Services (AD FS) allows an unauthorized attacker to perform spoofing over a network. |
| [CVE-2026-83646](https://nvd.nist.gov/vuln/detail/CVE-2026-83646) | 2026-10-13 | 4.8 | Spoofing | auth/network |  | Url redirection to untrusted site ('open redirect') in Active Directory Federation Services (AD FS) allows an authorized attacker to perform |
| [CVE-2026-83645](https://nvd.nist.gov/vuln/detail/CVE-2026-83645) | 2026-10-13 | 7.5 | DoS | unauth/network |  | Allocation of resources without limits or throttling in Active Directory Federation Services (AD FS) allows an unauthorized attacker to deny |
| [CVE-2026-83511](https://nvd.nist.gov/vuln/detail/CVE-2026-83511) | 2026-10-13 | 7.4 | Spoofing | unauth/network |  | Weak authentication in Active Directory Federation Services (AD FS) allows an unauthorized attacker to perform spoofing over a network. |
| [CVE-2026-70005](https://nvd.nist.gov/vuln/detail/CVE-2026-70005) | 2026-10-13 | 5.9 | Bypass | unauth/network |  | Weak authentication in Active Directory Federation Services (AD FS) allows an unauthorized attacker to bypass a security feature over a netw |
| [CVE-2026-69982](https://nvd.nist.gov/vuln/detail/CVE-2026-69982) | 2026-10-13 | 5.9 | Bypass | unauth/network |  | Weak authentication in Active Directory Federation Services (AD FS) allows an unauthorized attacker to bypass a security feature over a netw |
| [CVE-2026-103576](https://nvd.nist.gov/vuln/detail/CVE-2026-103576) | 2026-10-13 | 6.5 | Spoofing | unauth/network |  | Url redirection to untrusted site ('open redirect') in Active Directory Federation Services (AD FS) allows an unauthorized attacker to perfo |
| [CVE-2026-72978](https://nvd.nist.gov/vuln/detail/CVE-2026-72978) | 2026-09-08 | 5.9 | DoS | unauth/network |  | Allocation of resources without limits or throttling in Active Directory Federation Services (AD FS) allows an unauthorized attacker to deny |
| [CVE-2026-58529](https://nvd.nist.gov/vuln/detail/CVE-2026-58529) | 2026-07-14 | 7.1 | Info Disclosure | auth/network |  | Out-of-bounds read in Active Directory Federation Services (AD FS) allows an authorized attacker to disclose information over a network. |
| [CVE-2026-56155](https://nvd.nist.gov/vuln/detail/CVE-2026-56155) | 2026-07-14 | 7.8 | EoP | auth/local | да | Insufficient granularity of access control in Active Directory Federation Services (AD FS) allows an authorized attacker to elevate privileg |
| [CVE-2026-54983](https://nvd.nist.gov/vuln/detail/CVE-2026-54983) | 2026-07-14 | 7.5 | DoS | unauth/network |  | Stack-based buffer overflow in Active Directory Federation Services (AD FS) allows an unauthorized attacker to deny service over a network. |
| [CVE-2026-50695](https://nvd.nist.gov/vuln/detail/CVE-2026-50695) | 2026-07-14 | 7.5 | DoS | unauth/network |  | Stack-based buffer overflow in Active Directory Federation Services allows an unauthorized attacker to deny service over a network. |
| [CVE-2026-50684](https://nvd.nist.gov/vuln/detail/CVE-2026-50684) | 2026-07-14 | 4.8 | Spoofing | auth/network |  | Improper neutralization of input during web page generation ('cross-site scripting') in Active Directory Federation Services (AD FS) allows  |
| [CVE-2026-50647](https://nvd.nist.gov/vuln/detail/CVE-2026-50647) | 2026-07-14 | 7.5 | DoS | unauth/network |  | Loop with unreachable exit condition ('infinite loop') in Active Directory Federation Services (AD FS) allows an unauthorized attacker to de |
| [CVE-2026-50411](https://nvd.nist.gov/vuln/detail/CVE-2026-50411) | 2026-07-14 | 7.5 | DoS | unauth/network |  | Stack-based buffer overflow in Active Directory Federation Services (AD FS) allows an unauthorized attacker to deny service over a network. |
| [CVE-2026-50368](https://nvd.nist.gov/vuln/detail/CVE-2026-50368) | 2026-07-14 | 7.5 | DoS | unauth/network |  | Stack-based buffer overflow in Active Directory Federation Services allows an unauthorized attacker to deny service over a network. |
| [CVE-2026-50355](https://nvd.nist.gov/vuln/detail/CVE-2026-50355) | 2026-07-14 | 7.5 | DoS | unauth/network |  | Stack-based buffer overflow in Active Directory Federation Services allows an unauthorized attacker to deny service over a network. |
| [CVE-2026-50324](https://nvd.nist.gov/vuln/detail/CVE-2026-50324) | 2026-07-14 | 5.9 | DoS | unauth/network |  | Loop with unreachable exit condition ('infinite loop') in Active Directory Federation Services (AD FS) allows an unauthorized attacker to de |
| [CVE-2026-50304](https://nvd.nist.gov/vuln/detail/CVE-2026-50304) | 2026-07-14 | 7.5 | DoS | unauth/network |  | Stack-based buffer overflow in Active Directory Federation Services allows an unauthorized attacker to deny service over a network. |
| [CVE-2025-59258](https://nvd.nist.gov/vuln/detail/CVE-2025-59258) | 2025-10-14 | 6.2 | Info Disclosure | unauth/local |  | Insertion of sensitive information into log file in Active Directory Federation Services allows an unauthorized attacker to disclose informa |

## LDAP (12)

| CVE | Дата | CVSS | Влияние | Аутентификация | KEV | Описание |
|---|---|---|---|---|---|---|
| [CVE-2026-119958](https://nvd.nist.gov/vuln/detail/CVE-2026-119958) | 2026-11-10 | 9.8 | RCE | unauth/network |  | Out-of-bounds write in Windows LDAP - Lightweight Directory Access Protocol allows an unauthorized attacker to execute code over a network. |
| [CVE-2026-69428](https://nvd.nist.gov/vuln/detail/CVE-2026-69428) | 2026-09-08 | 7.5 | DoS | unauth/network |  | Out-of-bounds read in Windows LDAP - Lightweight Directory Access Protocol allows an unauthorized attacker to deny service over a network. |
| [CVE-2026-62795](https://nvd.nist.gov/vuln/detail/CVE-2026-62795) | 2026-08-11 | 8.8 | RCE | unauth/network |  | Use after free in Windows LDAP - Lightweight Directory Access Protocol allows an unauthorized attacker to execute code over a network. |
| [CVE-2026-62785](https://nvd.nist.gov/vuln/detail/CVE-2026-62785) | 2026-08-11 | 8.8 | RCE | unauth/network |  | Heap-based buffer overflow in Windows LDAP - Lightweight Directory Access Protocol allows an unauthorized attacker to execute code over a ne |
| [CVE-2026-34339](https://nvd.nist.gov/vuln/detail/CVE-2026-34339) | 2026-05-12 | 5.5 | DoS | auth/local |  | Null pointer dereference in Windows LDAP - Lightweight Directory Access Protocol allows an authorized attacker to deny service locally. |
| [CVE-2026-21243](https://nvd.nist.gov/vuln/detail/CVE-2026-21243) | 2026-02-10 | 7.5 | DoS | unauth/network |  | Null pointer dereference in Windows LDAP - Lightweight Directory Access Protocol allows an unauthorized attacker to deny service over a netw |
| [CVE-2026-20812](https://nvd.nist.gov/vuln/detail/CVE-2026-20812) | 2026-01-13 | 6.5 | Tampering | auth/network |  | Improper input validation in Windows LDAP - Lightweight Directory Access Protocol allows an authorized attacker to perform tampering over a  |
| [CVE-2025-29954](https://nvd.nist.gov/vuln/detail/CVE-2025-29954) | 2025-05-13 | 5.9 | DoS | unauth/network |  | Uncontrolled resource consumption in Windows LDAP - Lightweight Directory Access Protocol allows an unauthorized attacker to deny service ov |
| [CVE-2025-27469](https://nvd.nist.gov/vuln/detail/CVE-2025-27469) | 2025-04-08 | 7.5 | DoS | unauth/network |  | Uncontrolled resource consumption in Windows LDAP - Lightweight Directory Access Protocol allows an unauthorized attacker to deny service ov |
| [CVE-2025-26673](https://nvd.nist.gov/vuln/detail/CVE-2025-26673) | 2025-04-08 | 7.5 | DoS | unauth/network |  | Uncontrolled resource consumption in Windows LDAP - Lightweight Directory Access Protocol allows an unauthorized attacker to deny service ov |
| [CVE-2025-26670](https://nvd.nist.gov/vuln/detail/CVE-2025-26670) | 2025-04-08 | 8.1 | RCE | unauth/network |  | Use after free in Windows LDAP - Lightweight Directory Access Protocol allows an unauthorized attacker to execute code over a network. |
| [CVE-2025-26663](https://nvd.nist.gov/vuln/detail/CVE-2025-26663) | 2025-04-08 | 8.1 | RCE | unauth/network |  | Use after free in Windows LDAP - Lightweight Directory Access Protocol allows an unauthorized attacker to execute code over a network. |

## NTLM (13)

| CVE | Дата | CVSS | Влияние | Аутентификация | KEV | Описание |
|---|---|---|---|---|---|---|
| [CVE-2026-121680](https://nvd.nist.gov/vuln/detail/CVE-2026-121680) | 2026-11-10 | 7.5 | Spoofing | unauth/network |  | Exposure of sensitive information to an unauthorized actor in Windows NTLM allows an unauthorized attacker to perform spoofing over a networ |
| [CVE-2026-83709](https://nvd.nist.gov/vuln/detail/CVE-2026-83709) | 2026-10-13 | 7.8 | EoP | auth/local |  | Heap-based buffer overflow in Windows NTLM allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-50508](https://nvd.nist.gov/vuln/detail/CVE-2026-50508) | 2026-06-09 | 6.5 | Spoofing | unauth/network |  | Exposure of sensitive information to an unauthorized actor in Windows NTLM allows an unauthorized attacker to perform spoofing over a networ |
| [CVE-2026-21249](https://nvd.nist.gov/vuln/detail/CVE-2026-21249) | 2026-02-10 | 3.3 | Spoofing | unauth/local |  | External control of file name or path in Windows NTLM allows an unauthorized attacker to perform spoofing locally. |
| [CVE-2026-20925](https://nvd.nist.gov/vuln/detail/CVE-2026-20925) | 2026-01-13 | 6.5 | Spoofing | unauth/network |  | External control of file name or path in Windows NTLM allows an unauthorized attacker to perform spoofing over a network. |
| [CVE-2026-20872](https://nvd.nist.gov/vuln/detail/CVE-2026-20872) | 2026-01-13 | 6.5 | Spoofing | unauth/network |  | External control of file name or path in Windows NTLM allows an unauthorized attacker to perform spoofing over a network. |
| [CVE-2025-59284](https://nvd.nist.gov/vuln/detail/CVE-2025-59284) | 2025-10-14 | 3.3 | Spoofing | unauth/local |  | Exposure of sensitive information to an unauthorized actor in Windows NTLM allows an unauthorized attacker to perform spoofing locally. |
| [CVE-2025-54918](https://nvd.nist.gov/vuln/detail/CVE-2025-54918) | 2025-09-09 | 8.8 | EoP | auth/network |  | Improper authentication in Windows NTLM allows an authorized attacker to elevate privileges over a network. |
| [CVE-2025-53778](https://nvd.nist.gov/vuln/detail/CVE-2025-53778) | 2025-08-12 | 8.8 | EoP | auth/network |  | Improper authentication in Windows NTLM allows an authorized attacker to elevate privileges over a network. |
| [CVE-2025-24996](https://nvd.nist.gov/vuln/detail/CVE-2025-24996) | 2025-03-11 | 6.5 | Spoofing | unauth/network |  | External control of file name or path in Windows NTLM allows an unauthorized attacker to perform spoofing over a network. |
| [CVE-2025-24054](https://nvd.nist.gov/vuln/detail/CVE-2025-24054) | 2025-03-11 | 6.5 | Spoofing | unauth/network | да | External control of file name or path in Windows NTLM allows an unauthorized attacker to perform spoofing over a network. |
| [CVE-2025-21311](https://nvd.nist.gov/vuln/detail/CVE-2025-21311) | 2025-01-14 | 9.8 | Other | unknown/unknown |  | Windows NTLM V1 Elevation of Privilege Vulnerability |
| [CVE-2025-21217](https://nvd.nist.gov/vuln/detail/CVE-2025-21217) | 2025-01-14 | 6.5 | Spoofing | unknown/unknown |  | Windows NTLM Spoofing Vulnerability |

## Group Policy (5)

| CVE | Дата | CVSS | Влияние | Аутентификация | KEV | Описание |
|---|---|---|---|---|---|---|
| [CVE-2026-122912](https://nvd.nist.gov/vuln/detail/CVE-2026-122912) | 2026-12-08 | 4.7 | Info Disclosure | auth/local |  | Use of uninitialized resource in Windows Group Policy allows an authorized attacker to disclose information locally. |
| [CVE-2026-83932](https://nvd.nist.gov/vuln/detail/CVE-2026-83932) | 2026-10-13 | 7.8 | EoP | auth/local |  | Heap-based buffer overflow in Windows Group Policy allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-100217](https://nvd.nist.gov/vuln/detail/CVE-2026-100217) | 2026-10-13 | 7.8 | EoP | auth/local |  | Improper privilege management in Windows Group Policy allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-69717](https://nvd.nist.gov/vuln/detail/CVE-2026-69717) | 2026-09-08 | 8.0 | EoP | auth/network |  | Untrusted pointer dereference in Windows Group Policy allows an authorized attacker to elevate privileges over a network. |
| [CVE-2026-50391](https://nvd.nist.gov/vuln/detail/CVE-2026-50391) | 2026-07-14 | 7.8 | EoP | auth/local |  | Improper privilege management in Windows Group Policy allows an authorized attacker to elevate privileges locally. |

## Domain Controller (1)

| CVE | Дата | CVSS | Влияние | Аутентификация | KEV | Описание |
|---|---|---|---|---|---|---|
| [CVE-2026-50424](https://nvd.nist.gov/vuln/detail/CVE-2026-50424) | 2026-07-14 | 7.5 | DoS | unauth/network |  | Untrusted pointer dereference in Windows Domain Controller allows an unauthorized attacker to deny service over a network. |

## SMB (51)

| CVE | Дата | CVSS | Влияние | Аутентификация | KEV | Описание |
|---|---|---|---|---|---|---|
| [CVE-2026-145290](https://nvd.nist.gov/vuln/detail/CVE-2026-145290) | 2026-12-08 | 4.7 | Info Disclosure | auth/local |  | Concurrent execution using shared resource with improper synchronization ('race condition') in Windows SMB allows an authorized attacker to  |
| [CVE-2026-128298](https://nvd.nist.gov/vuln/detail/CVE-2026-128298) | 2026-12-08 | 5.5 | Info Disclosure | auth/local |  | Buffer over-read in Windows SMB Client allows an authorized attacker to disclose information locally. |
| [CVE-2026-122176](https://nvd.nist.gov/vuln/detail/CVE-2026-122176) | 2026-11-10 | 8.8 | RCE | auth/network |  | Heap-based buffer overflow in Windows SMB allows an authorized attacker to execute code over a network. |
| [CVE-2026-119988](https://nvd.nist.gov/vuln/detail/CVE-2026-119988) | 2026-11-10 | 7.1 | RCE | auth/network |  | Numeric truncation error in Windows SMB allows an authorized attacker to execute code over a network. |
| [CVE-2026-119870](https://nvd.nist.gov/vuln/detail/CVE-2026-119870) | 2026-11-10 | 7.0 | EoP | auth/local |  | Untrusted pointer dereference in Windows SMB Client allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-113825](https://nvd.nist.gov/vuln/detail/CVE-2026-113825) | 2026-11-10 | 7.5 | RCE | auth/network |  | Concurrent execution using shared resource with improper synchronization ('race condition') in Windows SMB Server Network Transport Driver ( |
| [CVE-2026-112972](https://nvd.nist.gov/vuln/detail/CVE-2026-112972) | 2026-11-10 | 7.5 | RCE | auth/network |  | Integer overflow or wraparound in Windows SMB Server allows an authorized attacker to execute code over a network. |
| [CVE-2026-112971](https://nvd.nist.gov/vuln/detail/CVE-2026-112971) | 2026-11-10 | 7.0 | EoP | auth/local |  | Heap-based buffer overflow in Windows SMB Client allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-112970](https://nvd.nist.gov/vuln/detail/CVE-2026-112970) | 2026-11-10 | 7.0 | EoP | auth/local |  | Use after free in Windows SMB Client allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-112812](https://nvd.nist.gov/vuln/detail/CVE-2026-112812) | 2026-11-10 | 7.0 | EoP | auth/local |  | Use after free in Windows SMB Client allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-96325](https://nvd.nist.gov/vuln/detail/CVE-2026-96325) | 2026-10-13 | 7.5 | DoS | unauth/network |  | Missing reference to active allocated resource in Windows SMB Server allows an unauthorized attacker to deny service over a network. |
| [CVE-2026-88127](https://nvd.nist.gov/vuln/detail/CVE-2026-88127) | 2026-10-13 | 7.0 | EoP | auth/local |  | Use after free in Windows SMB Server allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-84011](https://nvd.nist.gov/vuln/detail/CVE-2026-84011) | 2026-10-13 | 5.5 | Bypass | auth/local |  | Incorrect authorization in Windows SMB Client allows an authorized attacker to bypass a security feature locally. |
| [CVE-2026-83789](https://nvd.nist.gov/vuln/detail/CVE-2026-83789) | 2026-10-13 | 8.8 | EoP | unauth/network |  | Heap-based buffer overflow in Windows SMB Client allows an unauthorized attacker to elevate privileges over a network. |
| [CVE-2026-70133](https://nvd.nist.gov/vuln/detail/CVE-2026-70133) | 2026-10-13 | 7.5 | DoS | unauth/network |  | Allocation of resources without limits or throttling in Windows SMB Server allows an unauthorized attacker to deny service over a network. |
| [CVE-2026-72949](https://nvd.nist.gov/vuln/detail/CVE-2026-72949) | 2026-09-08 | 7.5 | DoS | unauth/network |  | Null pointer dereference in Windows SMB Server Network Transport Driver (srvnet.sys) allows an unauthorized attacker to deny service over a  |
| [CVE-2026-72936](https://nvd.nist.gov/vuln/detail/CVE-2026-72936) | 2026-09-08 | 8.1 | RCE | unauth/network |  | Use after free in Windows SMB Client allows an unauthorized attacker to execute code over a network. |
| [CVE-2026-69618](https://nvd.nist.gov/vuln/detail/CVE-2026-69618) | 2026-09-08 | 5.5 | Info Disclosure | auth/local |  | Out-of-bounds read in Windows SMB Client allows an authorized attacker to disclose information locally. |
| [CVE-2026-69572](https://nvd.nist.gov/vuln/detail/CVE-2026-69572) | 2026-09-08 | 5.7 | Info Disclosure | auth/network |  | Out-of-bounds read in Windows SMB Client allows an authorized attacker to disclose information over a network. |
| [CVE-2026-69544](https://nvd.nist.gov/vuln/detail/CVE-2026-69544) | 2026-09-08 | 7.8 | EoP | auth/local |  | Heap-based buffer overflow in Windows SMB Client allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-69403](https://nvd.nist.gov/vuln/detail/CVE-2026-69403) | 2026-09-08 | 5.5 | Info Disclosure | auth/local |  | Missing authorization in Windows SMB Server allows an authorized attacker to disclose information locally. |
| [CVE-2026-69374](https://nvd.nist.gov/vuln/detail/CVE-2026-69374) | 2026-09-08 | 6.5 | DoS | auth/network |  | Allocation of resources without limits or throttling in Windows SMB Server allows an authorized attacker to deny service over a network. |
| [CVE-2026-65794](https://nvd.nist.gov/vuln/detail/CVE-2026-65794) | 2026-08-11 | 6.5 | Info Disclosure | unauth/network |  | Buffer over-read in Windows SMB Client allows an unauthorized attacker to disclose information over a network. |
| [CVE-2026-62800](https://nvd.nist.gov/vuln/detail/CVE-2026-62800) | 2026-08-11 | 8.8 | RCE | auth/network |  | Heap-based buffer overflow in Windows SMB Server allows an authorized attacker to execute code over a network. |
| [CVE-2026-62799](https://nvd.nist.gov/vuln/detail/CVE-2026-62799) | 2026-08-11 | 7.8 | EoP | auth/local |  | Heap-based buffer overflow in Windows SMB Client allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-62790](https://nvd.nist.gov/vuln/detail/CVE-2026-62790) | 2026-08-11 | 8.8 | RCE | auth/network |  | Heap-based buffer overflow in Windows SMB Server allows an authorized attacker to execute code over a network. |
| [CVE-2026-62782](https://nvd.nist.gov/vuln/detail/CVE-2026-62782) | 2026-08-11 | 6.5 | Info Disclosure | unauth/network |  | Out-of-bounds read in Windows SMB Client allows an unauthorized attacker to disclose information over a network. |
| [CVE-2026-58531](https://nvd.nist.gov/vuln/detail/CVE-2026-58531) | 2026-07-14 | 7.5 | EoP | auth/network |  | Concurrent execution using shared resource with improper synchronization ('race condition') in Windows SMB allows an authorized attacker to  |
| [CVE-2026-57089](https://nvd.nist.gov/vuln/detail/CVE-2026-57089) | 2026-07-14 | 7.5 | RCE | unauth/network |  | Use after free in Windows SMB Server Network Transport Driver (srvnet.sys) allows an unauthorized attacker to execute code over a network. |
| [CVE-2026-56168](https://nvd.nist.gov/vuln/detail/CVE-2026-56168) | 2026-07-14 | 6.5 | DoS | auth/network |  | Null pointer dereference in Windows SMB Server allows an authorized attacker to deny service over a network. |
| [CVE-2026-54997](https://nvd.nist.gov/vuln/detail/CVE-2026-54997) | 2026-07-14 | 5.5 | Info Disclosure | auth/local |  | Use of uninitialized resource in Windows SMB allows an authorized attacker to disclose information locally. |
| [CVE-2026-50690](https://nvd.nist.gov/vuln/detail/CVE-2026-50690) | 2026-07-14 | 5.5 | Info Disclosure | auth/local |  | Use of uninitialized resource in Windows SMB allows an authorized attacker to disclose information locally. |
| [CVE-2026-50360](https://nvd.nist.gov/vuln/detail/CVE-2026-50360) | 2026-07-14 | 8.8 | EoP | auth/network |  | Incorrect implementation of authentication algorithm in Windows SMB Server allows an authorized attacker to elevate privileges over a networ |
| [CVE-2026-49801](https://nvd.nist.gov/vuln/detail/CVE-2026-49801) | 2026-07-14 | 5.5 | Info Disclosure | auth/local |  | Use of uninitialized resource in Windows SMB allows an authorized attacker to disclose information locally. |
| [CVE-2026-40410](https://nvd.nist.gov/vuln/detail/CVE-2026-40410) | 2026-05-12 | 7.0 | EoP | auth/local |  | Use after free in Windows SMB Client allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-26128](https://nvd.nist.gov/vuln/detail/CVE-2026-26128) | 2026-03-10 | 7.8 | EoP | auth/local |  | Improper authentication in Windows SMB Server allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-24294](https://nvd.nist.gov/vuln/detail/CVE-2026-24294) | 2026-03-10 | 7.8 | EoP | auth/local |  | Improper authentication in Windows SMB Server allows an authorized attacker to elevate privileges locally. |
| [CVE-2026-20934](https://nvd.nist.gov/vuln/detail/CVE-2026-20934) | 2026-01-13 | 7.5 | EoP | auth/network |  | Concurrent execution using shared resource with improper synchronization ('race condition') in Windows SMB Server allows an authorized attac |
| [CVE-2026-20927](https://nvd.nist.gov/vuln/detail/CVE-2026-20927) | 2026-01-13 | 5.3 | DoS | auth/network |  | Concurrent execution using shared resource with improper synchronization ('race condition') in Windows SMB Server allows an authorized attac |
| [CVE-2026-20926](https://nvd.nist.gov/vuln/detail/CVE-2026-20926) | 2026-01-13 | 7.5 | EoP | auth/network |  | Concurrent execution using shared resource with improper synchronization ('race condition') in Windows SMB Server allows an authorized attac |
| [CVE-2026-20921](https://nvd.nist.gov/vuln/detail/CVE-2026-20921) | 2026-01-13 | 7.5 | EoP | auth/network |  | Concurrent execution using shared resource with improper synchronization ('race condition') in Windows SMB Server allows an authorized attac |
| [CVE-2026-20919](https://nvd.nist.gov/vuln/detail/CVE-2026-20919) | 2026-01-13 | 7.5 | EoP | auth/network |  | Concurrent execution using shared resource with improper synchronization ('race condition') in Windows SMB Server allows an authorized attac |
| [CVE-2026-20848](https://nvd.nist.gov/vuln/detail/CVE-2026-20848) | 2026-01-13 | 7.5 | EoP | auth/network |  | Concurrent execution using shared resource with improper synchronization ('race condition') in Windows SMB Server allows an authorized attac |
| [CVE-2025-59280](https://nvd.nist.gov/vuln/detail/CVE-2025-59280) | 2025-10-14 | 3.1 | Tampering | unauth/network |  | Improper authentication in Windows SMB Client allows an unauthorized attacker to perform tampering over a network. |
| [CVE-2025-58726](https://nvd.nist.gov/vuln/detail/CVE-2025-58726) | 2025-10-14 | 7.5 | EoP | auth/network |  | Improper access control in Windows SMB Server allows an authorized attacker to elevate privileges over a network. |
| [CVE-2025-54101](https://nvd.nist.gov/vuln/detail/CVE-2025-54101) | 2025-09-09 | 4.8 | RCE | auth/network |  | Use after free in Windows SMBv3 Client allows an authorized attacker to execute code over a network. |
| [CVE-2025-50169](https://nvd.nist.gov/vuln/detail/CVE-2025-50169) | 2025-08-12 | 7.5 | RCE | unauth/network |  | Concurrent execution using shared resource with improper synchronization ('race condition') in Windows SMB allows an unauthorized attacker t |
| [CVE-2025-48802](https://nvd.nist.gov/vuln/detail/CVE-2025-48802) | 2025-07-08 | 6.5 | Spoofing | auth/network |  | Improper certificate validation in Windows SMB allows an authorized attacker to perform spoofing over a network. |
| [CVE-2025-33073](https://nvd.nist.gov/vuln/detail/CVE-2025-33073) | 2025-06-10 | 8.8 | EoP | auth/network | да | Improper access control in Windows SMB allows an authorized attacker to elevate privileges over a network. |
| [CVE-2025-32718](https://nvd.nist.gov/vuln/detail/CVE-2025-32718) | 2025-06-10 | 7.8 | EoP | auth/local |  | Integer overflow or wraparound in Windows SMB allows an authorized attacker to elevate privileges locally. |
| [CVE-2025-29956](https://nvd.nist.gov/vuln/detail/CVE-2025-29956) | 2025-05-13 | 5.4 | Info Disclosure | auth/network |  | Buffer over-read in Windows SMB allows an authorized attacker to disclose information over a network. |
