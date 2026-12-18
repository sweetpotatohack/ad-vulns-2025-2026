# AD light lab (Samba AD DC in Docker)

Лёгкая **AD-совместимая** лаба в двух контейнерах для отработки разведки AD,
проверки инструментов (ldapsearch/impacket/smbclient/kinit) и наших
чек-скриптов. **Это не Windows AD** — Microsoft CVE из каталога здесь
не воспроизводятся.

## Состав

| Сервис | Контейнер | Что делает |
|---|---|---|
| `dc` | `ad-light-dc` | Samba AD DC (Debian 12, Samba 4.17): LDAP 389, Kerberos 88, SMB 445, DNS 53 |
| `attacker` | `ad-light-attacker` | Debian + ldap-utils, smbclient, krb5-user, dnsutils, impacket, python3 |

Домен: **CORP.LOCAL** (NetBIOS `CORP`).

- Administrator: `Passw0rd!123`
- Обычные пользователи: `alice`, `bob`, `carol` — пароль `UserPass!234`
- У `alice` добавлен SPN `HTTP/web.corp.local` (для проверки Kerberoasting-инструментов)

Порты на localhost: `13389` (LDAP), `10445` (SMB), `10088` (Kerberos TCP/UDP),
`10053` (DNS TCP/UDP).

## Запуск

```bash
./lab/run.sh
```

Скрипт соберёт/поднимет контейнеры, дождётся LDAP и запустит
`lab/checks/ad_surface_check.py` внутри attacker-контейнера.

Ручной запуск:

```bash
docker compose -f lab/docker-compose.yml up -d --build
# подождать ~15-20 c (provision + старт samba)
docker exec ad-light-attacker python3 /opt/lab/checks/ad_surface_check.py
```

Остановка:

```bash
docker compose -f lab/docker-compose.yml down -v
```

## Что уже проверено в этой лабе

- LDAP rootDSE: `namingContexts` = `DC=corp,DC=local` и др.;
- простой bind пользователем `alice@CORP.LOCAL` (лаба намеренно разрешает
  simple bind без TLS);
- поиск пользователей: `alice`, `bob`, `carol`, `krbtgt`, `Administrator`, ...;
- SMB: шары `sysvol`, `netlogon`, `IPC$`, SMB1 отключён;
- Kerberos: `kinit alice@CORP.LOCAL` успешно, выдан TGT;
- `GetUserSPNs.py` показывает Kerberoastable `HTTP/web.corp.local` (alice);
- DNS SRV: `_ldap._tcp.dc._msdcs.corp.local`, `_kerberos._tcp.dc._msdcs.corp.local`.

## Ручные команды (из attacker-контейнера)

```bash
docker exec -it ad-light-attacker bash

ldapsearch -x -H ldap://dc.corp.local -s base -b "" namingContexts defaultNamingContext
ldapsearch -x -H ldap://dc.corp.local -D "alice@CORP.LOCAL" -w 'UserPass!234' \
  -b "DC=corp,DC=local" -s sub "(objectClass=user)" sAMAccountName
smbclient -L //dc.corp.local -U 'CORP\alice%UserPass!234'
echo 'UserPass!234' | kinit alice@CORP.LOCAL && klist
GetUserSPNs.py CORP.LOCAL/alice:UserPass!234 -dc-ip 172.28.0.10
GetNPUsers.py CORP.LOCAL/ -dc-ip 172.28.0.10 -usersfile /tmp/users.txt
```

## Важные ограничения

- **Не Windows AD.** Samba реализует протоколы AD (LDAP/Kerberos/SMB/DNS), но
  не содержит кода Microsoft Windows; 200 CVE из `docs/CATALOG.md` —
  Windows-специфичные (AD DS/Kerberos/Netlogon/AD CS/AD FS/LDAP/NTLM/GPO/SMB) —
  в этой лабе не эксплуатируются.
- Нет AD CS и AD FS, нет GPO-клиента/Windows-специфичных RPC-эндпоинтов.
- Лаба намеренно ослаблена (`ldap server require strong auth = no`) — не
  переносить настройки на прод.
- Для `dc` в compose добавлен `cap_add: [SYS_ADMIN]`: без него provision
  Samba не может выставить `security.NTACL` xattr в контейнере (Access denied).
- Для реальной проверки Microsoft CVE нужна Windows Server VM (AD DS / AD CS /
  AD FS) со снапшотом до/после патча; см. `docs/RECON.md`.
