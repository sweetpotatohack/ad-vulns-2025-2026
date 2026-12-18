# План тестирования и публикации AD CVE

Статусы: `todo` → `in-lab` → `verified` → `published`. Публикуем только то, что реально подтверждено в лабе; остальное — research-only.

## Правила

- **DoS не тестируем** (нельзя нагружать прод/цель; в активные проверки не входит).
- **Windows-only Microsoft CVE** проверяются только в Windows AD VM (AD DS/AD CS/AD FS), не в Samba-лабе.
- **Samba/FreeIPA/389ds CVE** можно проверять в Docker-лабах (Samba AD DC уже поднят; 389ds/FreeIPA контейнеры добавляются).
- Публикуем PoC только после воспроизведения в лабе; для остальных — описание, root cause, ссылки.

## Этап 1 — Docker-лабы (можно начинать сейчас)

Текущая лаба: `lab/` — Samba AD DC 4.17 + attacker (LDAP/Kerberos/SMB/DNS), см. `lab/README.md`.
Она проверяет разведку/поверхность AD-протоколов. Для CVE-проверок нужен **уязвимый билд** конкретной версии (пин/сборка из исходников), а не пропатченный Debian-пакет.

### Samba AD DC / Samba

| Приоритет | CVE | CVSS | Что | Как проверять в Docker | Статус |
|---|---|---|---|---|---|
| 1 | [`CVE-2026-58222`](https://github.com/sweetpotatohack/CVE-2026-58222) | 8.8 | Samba AD DC: LDAP Compare injection → раскрытие `msKds-RootKeyData` (gMSA) | Samba 4.24.4 Docker-лаба; PoC восстановил оба 64-байтных KDS root key, `MATCH: True` с эталоном | **verified/published** |
| 1 | [`CVE-2026-58221`](https://github.com/sweetpotatohack/CVE-2026-58221) | 8.8 | Samba AD DC: low-priv LDAP modify `@MODULES` → обход ACL / domain takeover | Samba 4.24.4 Docker-лаба; safe-write PoC → `VULNERABLE` | **verified/published** |
| 1 | `CVE-2026-4408` | 9.0 | Samba: misconfig check password script (file servers / classic DC) | Samba AD DC с опцией check password script | todo |
| 1 | [`CVE-2026-4480`](https://github.com/sweetpotatohack/CVE-2026-4480) | 10.0 | Samba printing: unauthenticated RCE через `%J` в print command | Samba 4.24.2 Docker-лаба; PoC (гость) → `uid=65534(nobody)`, `RCE CONFIRMED` | **verified/published** |
| 2 | `CVE-2026-3238` | 7.5 | Samba WINS server (AD DC): DoS/SMB | Samba AD DC + WINS-запросы | todo |
| 2 | `CVE-2026-58216` | 5.3 | Samba KDC kpasswd: OOB read | Samba AD DC + kpasswd-запросы | todo |
| 2 | `CVE-2026-58218` | 5.3 | Samba internal DNS: TKEY cache | Samba AD DC + DNS TKEY | todo |
| 2 | [`CVE-2026-3012`](https://github.com/sweetpotatohack/CVE-2026-3012) | 8.0 | Samba: CA-сертификат для auto-enrollment GPO тянется по HTTP без проверки | Samba 4.24.2 Docker-лаба + фейковый NDES HTTP-сервер; PoC вызвал `cert_enroll()` → attacker CA установлен в `ca-certificates.crt` | **verified/published** |
| 1 | [`CVE-2025-10230`](https://github.com/sweetpotatohack/CVE-2025-10230) | 10.0 | Samba AD DC: RCE через инъекцию в `wins hook` (NetBIOS name) | Samba 4.22.4 Docker-лаба (AD DC, `wins support=yes`, `wins hook`); WINS-пакет с именем `$(id)` → hook log `add uid=0(root) ...` | **verified/published** |
| 3 | `CVE-2026-1933` | 7.1 | Samba reparse points, read only = yes | Samba share + SMB-клиент | todo |

### FreeIPA / 389 Directory Server

| Приоритет | CVE | CVSS | Что | Как проверять в Docker | Статус |
|---|---|---|---|---|---|
| 1 | [`CVE-2026-76578`](https://github.com/sweetpotatohack/CVE-2026-76578) | 9.8 | FreeIPA: анонимный self-managed OTP ADD → произвольный Kerberos principal → admin takeover | FreeIPA 4.13.1-9.fc44 + 389ds 3.2.0-15.fc44 (systemd-контейнер); PoC: анонимный ADD → kinit → TGT `admin@TEST.LOCAL` → GSSAPI bind `uid=admin` | **verified/published** |
| 1 | [`CVE-2026-108122`](https://github.com/sweetpotatohack/CVE-2026-108122) | 9.8 | FreeIPA: предсказуемый all-zero `ipaNTHash` → NTLM pass-the-hash через Samba `ipa-sam` | FreeIPA 4.13.1 + `ipa-adtrust-install` (Samba 4.24.0, `ipasam.so`); `AllowNThash` off → `ipaNTHash=000...`, `rpcclient --pw-nt-hash` проходит | **verified/published** |
| 1 | [`CVE-2026-102498`](https://github.com/sweetpotatohack/CVE-2026-102498) | 8.1 | FreeIPA/389ds: VLV ACI даёт `proxy` анонимам → proxied auth как admin → ADD под `cn=config` | 389ds 3.1.2 Docker-лаба (VLV ACI + delegated add); анонимный `ProxyAuthzControl(dn:admin)` создал `nsSlapdPlugin` entry | **verified/published** |
| 1 | [`CVE-2026-115423`](https://github.com/sweetpotatohack/CVE-2026-115423) | 6.5 | FreeIPA/389ds: ACI `SEARCH` + ordering-фильтр → побайтовая утечка `userPassword`/`krbPrincipalKey` без VLV | 389ds 3.1.2 Docker-лаба (FreeIPA-подобная ACI); PoC восстановил 143-байтный `{PBKDF2-SHA512}`, `MATCH: True` | **verified/published** |
| 2 | `CVE-2026-90958` | 9.1 | FreeIPA: SMB/NTLM не увеличивает счётчик lockout | FreeIPA + AD-trust/SMB (сложно: нужен trust) | todo |
| 2 | `CVE-2026-11861` | 9.6 | FreeIPA: обход аутентификации AD-пользователей при trust | FreeIPA + AD trust (нужен второй DC) | todo |
| 2 | [`CVE-2026-18147`](https://github.com/sweetpotatohack/CVE-2026-18147) | 8.1 | FreeIPA Web UI: DOM XSS на странице сброса пароля (`url` без экранирования) | FreeIPA 4.13.1-9.fc44 Docker-лаба + Chromium/CDP; `?url="><img onerror=...>` → XSS после сброса пароля, title `XSS_PWNED_18147` | **verified/published** |
| 2 | `CVE-2026-19550` | 8.2 | FreeIPA: trust-fetch-domains read-only permission | FreeIPA-контейнер + CLI/API | todo |
| 3 | `CVE-2026-11610` | 8.8 | 389ds: heap overflow в SASL I/O (DoS; нужен SASL bind SSF>0) | публичного PoC нет; 11610 — DoS (не тестируем), 11774 — RCE/DoS без PoC | skipped (DoS/no PoC) |
| 3 | `CVE-2026-11774` | 7.6 | 389ds: integer overflow в SASL I/O (RCE/DoS; нужен SASL bind SSF>0) | публичного PoC нет; требуется своя разработка | backlog |
| 3 | `CVE-2026-76561` | 7.2 | Dogtag PKI (FreeIPA CA): импорт профиля | FreeIPA/Dogtag контейнер | todo |
| 3 | `CVE-2026-13097` | 8.7 | FreeIPA: uniqueness constraint Kerberos principal → EoP | FreeIPA-контейнер | todo |
| 3 | `CVE-2026-107934` | 9.1 | FreeIPA: krbPrincipalMatch → host→domain admin | FreeIPA-контейнер + host-учётка | todo |

## Этап 2 — Windows AD VM (приоритет по 200 Microsoft CVE)

Отобрано объединение: CISA KEV, CVSS >= 9.0, unauth network RCE, наличие выделенного публичного PoC. Для каждого нужна Windows Server VM с ролью и снапшотом до патча.

| # | CVE | Компонент | CVSS | Влияние | Условия | KEV | Публичный PoC | Что нужно в лабе |
|---|---|---|---|---|---|---|---|---|
| 1 | [CVE-2026-119948](cves/CVE-2026-119948.md) | AD DS | 7.5 | RCE | auth/network |  | 1337or420/cve-2026-119948-windows-ad-rce | Windows Server DC (AD DS) |
| 2 | [CVE-2026-118148](cves/CVE-2026-118148.md) | AD DS | 8.8 | EoP | auth/network |  | Dannners/CVE-2026-118148_POC | Windows Server DC (AD DS) |
| 3 | [CVE-2026-96222](cves/CVE-2026-96222.md) | AD FS | 7.4 | Spoofing | unauth/network |  | hashgraph-online/cve-2026-96222-ad-fs-certificate-trust | Windows Server + AD FS |
| 4 | [CVE-2026-54121](cves/CVE-2026-54121.md) | AD CS | 8.8 | EoP | auth/network |  | aniqfakhrul/CVE-2026-54121 | Windows Server + AD CS |
| 5 | [CVE-2026-33826](cves/CVE-2026-33826.md) | AD DS | 8.0 | RCE | auth/adjacent |  | kaleth4/CVE-2026-33826 | Windows Server DC (AD DS) |
| 6 | [CVE-2026-27912](cves/CVE-2026-27912.md) | Kerberos | 8.0 | EoP | auth/adjacent |  | Semperis-Community/ResetNightmare | DC / KDC |
| 7 | [CVE-2026-26128](cves/CVE-2026-26128.md) | SMB | 7.8 | EoP | auth/local |  | jarnovandenbrink/CVE-2026-26128 | Windows SMB server/client |
| 8 | [CVE-2026-25177](cves/CVE-2026-25177.md) | AD DS | 8.8 | EoP | auth/network |  | danaug23/detect_CVE-2026-25177 | Windows Server DC (AD DS) |
| 9 | [CVE-2026-24294](cves/CVE-2026-24294.md) | SMB | 7.8 | EoP | auth/local |  | 0xNDI/CVE-2026-24294 | Windows SMB server/client |
| 10 | [CVE-2025-59284](cves/CVE-2025-59284.md) | NTLM | 3.3 | Spoofing | unauth/local |  | lytnc/CVE-2025-59284-PoC | Windows client/server |
| 11 | [CVE-2025-54918](cves/CVE-2025-54918.md) | NTLM | 8.8 | EoP | auth/network |  | Wh0am123/CVE-2025-54918-POC | Windows client/server |
| 12 | [CVE-2025-53779](cves/CVE-2025-53779.md) | Kerberos | 7.2 | EoP | auth/network |  | b5null/Invoke-BadSuccessor.ps1 | DC / KDC |
| 13 | [CVE-2025-29810](cves/CVE-2025-29810.md) | AD DS | 7.5 | EoP | auth/network |  | aleongx/CVE-2025-29810-check | Windows Server DC (AD DS) |
| 14 | [CVE-2025-27740](cves/CVE-2025-27740.md) | AD CS | 8.8 | EoP | auth/network |  | Dannners/CVE-2025-27740_POC | Windows Server + AD CS |
| 15 | [CVE-2025-21293](cves/CVE-2025-21293.md) | AD DS | 8.8 | Other | unknown/unknown |  | ahmedumarehman/CVE-2025-21293 | Windows Server DC (AD DS) |
| 16 | [CVE-2026-72936](cves/CVE-2026-72936.md) | SMB | 8.1 | RCE | unauth/network |  | — | Windows SMB server/client |
| 17 | [CVE-2026-69546](cves/CVE-2026-69546.md) | AD DS | 8.1 | RCE | unauth/network |  | — | Windows Server DC (AD DS) |
| 18 | [CVE-2026-69524](cves/CVE-2026-69524.md) | AD DS | 8.1 | RCE | unauth/network |  | — | Windows Server DC (AD DS) |
| 19 | [CVE-2026-62795](cves/CVE-2026-62795.md) | LDAP | 8.8 | RCE | unauth/network |  | — | DC / Windows LDAP |
| 20 | [CVE-2026-62785](cves/CVE-2026-62785.md) | LDAP | 8.8 | RCE | unauth/network |  | — | DC / Windows LDAP |
| 21 | [CVE-2026-57089](cves/CVE-2026-57089.md) | SMB | 7.5 | RCE | unauth/network |  | — | Windows SMB server/client |
| 22 | [CVE-2026-49164](cves/CVE-2026-49164.md) | AD DS | 8.1 | RCE | unauth/network |  | — | Windows Server DC (AD DS) |
| 23 | [CVE-2025-50169](cves/CVE-2025-50169.md) | SMB | 7.5 | RCE | unauth/network |  | — | Windows SMB server/client |
| 24 | [CVE-2025-26670](cves/CVE-2025-26670.md) | LDAP | 8.1 | RCE | unauth/network |  | — | DC / Windows LDAP |
| 25 | [CVE-2025-26663](cves/CVE-2025-26663.md) | LDAP | 8.1 | RCE | unauth/network |  | — | DC / Windows LDAP |
| 26 | [CVE-2026-70229](cves/CVE-2026-70229.md) | AD DS | 8.1 | RCE | unauth/network |  | oOSH4rpZOo/CVE-2026-70229 | Windows Server DC (AD DS) |
| 27 | [CVE-2026-49179](cves/CVE-2026-49179.md) | AD DS | 8.8 | RCE | unauth/network |  | overgrowncarrot1/CVE-2026-49179-Active-Directory-WriteSPNScript-Command-Injection | Windows Server DC (AD DS) |
| 28 | [CVE-2026-85844](cves/CVE-2026-85844.md) | Kerberos | 9.8 | EoP | unauth/network |  | — | DC / KDC |
| 29 | [CVE-2026-96252](cves/CVE-2026-96252.md) | AD FS | 9.1 | Spoofing | unauth/network |  | — | Windows Server + AD FS |
| 30 | [CVE-2025-21311](cves/CVE-2025-21311.md) | NTLM | 9.8 | Other | unknown/unknown |  | — | Windows client/server |
| 31 | [CVE-2026-72982](cves/CVE-2026-72982.md) | Netlogon | 9.8 | RCE | unauth/network |  | — | DC (Netlogon) |
| 32 | [CVE-2026-119958](cves/CVE-2026-119958.md) | LDAP | 9.8 | RCE | unauth/network |  | googlesky/CVE-2026-119958 | DC / Windows LDAP |
| 33 | [CVE-2026-41089](cves/CVE-2026-41089.md) | Netlogon | 9.8 | RCE | unauth/network |  | 0xABCD01/CVE-2026-41089 | DC (Netlogon) |
| 34 | [CVE-2026-56155](cves/CVE-2026-56155.md) | AD FS | 7.8 | EoP | auth/local | да | — | Windows Server + AD FS |
| 35 | [CVE-2025-24054](cves/CVE-2025-24054.md) | NTLM | 6.5 | Spoofing | unauth/network | да | — | Windows client/server |
| 36 | [CVE-2025-33073](cves/CVE-2025-33073.md) | SMB | 8.8 | EoP | auth/network | да | mverschu/CVE-2025-33073 | Windows SMB server/client |

Всего в очереди этапа 2: **36** CVE. Полное описание каждого — `docs/cves/<CVE>.md`.

### Первая волна (рекомендую):

1. `CVE-2026-119958` — LDAP 9.8 unauth RCE, PoC `googlesky/CVE-2026-119958`.
2. `CVE-2026-41089` — Netlogon 9.8 unauth RCE, PoC `0xABCD01/CVE-2026-41089`.
3. `CVE-2026-54121` — AD CS 8.8 (Certighost), PoC `aniqfakhrul/CVE-2026-54121`.
4. `CVE-2026-27912` — Kerberos 8.0 ResetNightmare, PoC `Semperis-Community/ResetNightmare`.
5. `CVE-2025-33073` — SMB 8.8 KEV, PoC `mverschu/CVE-2025-33073`.
6. `CVE-2026-56155` — AD FS 7.8 KEV (PoC искать/разрабатывать).
7. `CVE-2026-70229`, `CVE-2026-118148`, `CVE-2026-49179` — AD DS 8.x, есть PoC.

## Этап 3 — research-only / backlog

- Остальные Microsoft AD CVE из каталога (164 шт.) — описания, root cause, патчи, ссылки; активная проверка не планируется до появления PoC/условий.
- DoS-записи — только справочник, не тестируем.
- Локальные EoP без публичного PoC — проверяются по патч-левелу (`scripts/ad_inventory.ps1`).

## Инфраструктура для следующих шагов

- Сейчас: `lab/` (Samba AD DC + attacker) — готово; `lab/run.sh`.
- Для Samba CVE: собрать контейнер с уязвимой версией Samba (пин версии/исходники) и прогнать сценарии; результаты — в `docs/cves/<CVE>.md` и отдельные PoC.
- Для FreeIPA: поднять FreeIPA-контейнер (systemd) / 389ds-контейнер; проверить CVE-2026-102498, 115423, 76578, 11610 и др.
- Для Windows: Windows Server 2022/2025 eval VM + AD DS/AD CS/AD FS (KVM/Hyper-V/VMware), снапшоты pre/post patch; атакующий — Kali/Windows.

## Результаты (verified/published)

- `CVE-2026-58222` — https://github.com/sweetpotatohack/CVE-2026-58222 — Samba 4.24.4 lab; LDAP Compare oracle восстановил 2 × 64-байтных `msKds-RootKeyData`; сверка с `samba-tool ... --show-secrets --json`: `MATCH: True`.
- `CVE-2026-58221` — https://github.com/sweetpotatohack/CVE-2026-58221 — Samba 4.24.4 lab; safe-write в `@MODULES/@LIST` от `lowpriv` подтверждён (`VULNERABLE`).

- `CVE-2026-4480` — https://github.com/sweetpotatohack/CVE-2026-4480 — Samba 4.24.2 print server; PoC без кредов (guest) через spoolss → `uid=65534(nobody)`.
- `CVE-2026-4408` — https://github.com/sweetpotatohack/CVE-2026-4408 — Samba 4.24.2 file server + `samba-dcerpcd`; PoC с low-priv `lowpriv` через SAMR → `uid=1000(lowpriv)` (анонимно `rpc_s_access_denied`).

- `CVE-2026-115423` — https://github.com/sweetpotatohack/CVE-2026-115423 — 389ds 3.1.2 + FreeIPA-like ACI (`allow (search)` на `userPassword` для `all`); обычный LDAP Search с `userPassword:2.5.13.18:=...` восстановил 143-байтный PBKDF2-хеш за 1432 запроса, `MATCH: True`.

- `CVE-2026-2340` — https://github.com/sweetpotatohack/CVE-2026-2340 — Samba 4.24.2 + `vfs_worm`; прямая перезапись защищённого файла `STATUS_ACCESS_DENIED`, rename свежего файла поверх защищённого успешен → `VULNERABLE`.
- `CVE-2026-1933` — https://github.com/sweetpotatohack/CVE-2026-1933 — Samba 4.24.2, шара `read only = yes`; read-only хендлер: `FSCTL_SET_REPARSE_POINT`/`GET`/`DELETE` успешны, `FILE_ATTRIBUTE_REPARSE_POINT=True` → `VULNERABLE`.

- `CVE-2026-102498` — https://github.com/sweetpotatohack/CVE-2026-102498 — 389ds 3.1.2 + FreeIPA-подобные ACI; анонимный ADD с `ProxyAuthzControl(dn:admin)` под `cn=features,cn=config` успешен, DM подтвердил запись `nsSlapdPlugin`.
- `CVE-2026-3012` — https://github.com/sweetpotatohack/CVE-2026-3012 — Samba 4.24.2 `cert_enroll()`; CA-дескриптор с hostname фейкового NDES и благонадёжным LDAP `cACertificate`; установлен attacker CA с HTTP и добавлен в `/etc/ssl/certs/ca-certificates.crt`.

- `CVE-2026-76578` — https://github.com/sweetpotatohack/CVE-2026-76578 — FreeIPA 4.13.1 + 389ds 3.2.0-15 (Koji RPM); анонимный ADD OTP-записи с `ipatokenOwner=""` (`SELFDN`, CVE-2026-76560) и произвольными атрибутами; `krbCanonicalName: admin` без realm обходит uniqueness (CVE-2026-13097), KDC выдаёт TGT `admin@TEST.LOCAL`, GSSAPI bind → `dn: uid=admin,cn=users,cn=accounts,dc=test,dc=local` (`cn=admins`).

- `CVE-2026-18147` — https://github.com/sweetpotatohack/CVE-2026-18147 — FreeIPA 4.13.1 Web UI `LoginScreen.js`: `redirect()` вставляет `url` из query в HTML без экранирования после успешного `reset_password`; браузерный PoC (Chromium/CDP) подтвердил выполнение `onerror` (`XSS_PWNED_18147`). Фикс — `5db40d1b9f` (release-4-13-5+).
- `CVE-2026-108122` — https://github.com/sweetpotatohack/CVE-2026-108122 — FreeIPA 4.13.1-9.fc44 + Samba ipasam (adtrust): после `ipa config-mod --delattr ipaconfigstring=AllowNThash` новый пользователь получил 16 нулевых байт в `ipaNTHash`; `rpcclient -U withoutnthash --pw-nt-hash --password 00000000000000000000000000000000 -c enumtrust` → rc=0; контрольные сценарии (реальный пароль / чужой нулевой / валидный хеш) корректны. Фикс — коммит `cf7817c5c1` в `ipa-sam`.
- `CVE-2025-10230` — https://github.com/sweetpotatohack/CVE-2025-10230 — Samba 4.22.4 AD DC + WINS + wins hook; UDP/137 WINS multi-home registration packet (opcode 0xF) с NetBIOS-именем `$(id)` → `sh -c` в `wins_hook()` выполнил подстановку, в `/tmp/wins_hook.log` появилось `add uid=0(root) gid=0(root) ...`; фикс — `f25e8ccf0d` (4.23.2 / 4.22.5 / 4.21.9).
