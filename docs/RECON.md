# Разведка AD и сбор данных для проверки CVE

Цель: собрать информацию о домене/контроллерах/ролях и патч-левеле, чтобы
понять, какие CVE из каталога применимы, и иметь входные данные для лабы/теста.

> Только для авторизованного тестирования.

## 1. Найти контроллеры домена (DNS SRV)

```bash
dig +short SRV _ldap._tcp.dc._msdcs.CORP.LOCAL
dig +short SRV _kerberos._tcp.dc._msdcs.CORP.LOCAL
dig +short SRV _ldap._tcp.CORP.LOCAL
```

## 2. Базовый фингерпринт DC (SMB/LDAP)

```bash
# версия ОС/сборка, домен, SMB signing, SMBv1
nxc smb DC01.corp.local -u 'user' -p 'password'

# LDAP rootDSE
ldapsearch -x -H ldap://DC01.corp.local -b "" -s base \
  '(objectClass=*)' namingContexts supportedControl supportedLDAPVersion defaultNamingContext
```

Что смотреть:
- `defaultNamingContext` / `namingContexts` — суффикс домена;
- `supportedControl` — какие контролы доступны;
- версия ОС/сборка из SMB-баннера/`nxc smb` (ориентир для сверки с патчами);
- SMB signing / SMBv1 (важно для SMB/NTLM CVE).

## 3. Пользователи, группы, доверия (LDAP)

```bash
# пользователи (минимальные права)
ldapsearch -x -H ldap://DC01.corp.local -D "user@corp.local" -w 'password' \
  -b "DC=corp,DC=local" -s sub "(objectClass=user)" sAMAccountName userPrincipalName

# Kerberoastable / AS-REP roastable (для проверки Kerberos-поверхности)
impacket-GetUserSPNs corp.local/user:password -dc-ip DC01 -request
impacket-GetNPUsers corp.local/ -dc-ip DC01 -usersfile users.txt
```

## 4. AD CS (сертификаты)

```bash
certipy find -u user@corp.local -p 'password' -dc-ip DC01 -vulnerable
certipy find -u user@corp.local -p 'password' -dc-ip DC01 -text
```

Смотреть шаблоны, права enrollment, ESC-конфигурации — многие AD CS CVE требуют
доступа к CA/шаблонам и доменной учётки.

## 5. AD FS

```bash
curl -k -s -D - https://adfs.corp.local/adfs/ls/ | head
curl -k -s https://adfs.corp.local/FederationMetadata/2007-06/FederationMetadata.xml | head
```

## 6. Патч-левел (Windows hosts)

Удалённо точную сборку/hotfix обычно не видно; нужен доступ на хост (WinRM/RDP/агент).
На каждом DC/сервере:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\ad_inventory.ps1
# или удалённо:
Invoke-Command -ComputerName DC01 -FilePath .\scripts\ad_inventory.ps1
```

Скрипт выводит:
- `OS`, `Version`, `BuildNumber`, последние hotfix/CU;
- установленные роли (AD DS, AD CS, AD FS, DNS, ...);
- домен и список DC (`Get-ADDomainController`);
- LSA/NTDS настройки (LmCompatibilityLevel, LDAPServerIntegrity и т.п.).

## 7. Сопоставить с каталогом

1. Открыть `docs/CATALOG.md` и отфильтровать по компоненту (AD DS / Kerberos /
   Netlogon / AD CS / AD FS / LDAP / NTLM / GPO / SMB).
2. Для каждого подозрительного CVE — `docs/cves/<CVE>.md`:
   - условия (auth/scope), поверхность, нужные роли;
   - публичный PoC (если есть);
   - ссылка на NVD/MSRC.
3. Сравнить дату последнего CU/сборку с датой исправления в MSRC.
4. Проверка эксплуатации — только в изолированной Windows AD-лабе
   (снапшот до/после патча).

## 8. Windows AD-лаба (когда появится Windows VM)

- Windows Server 2019/2022/2025 (eval ISO) в Hyper-V/VMware/QEMU с KVM.
- Роли: AD DS (новый лес/домен), при необходимости AD CS (Enterprise CA),
  AD FS, DNS.
- Снапшот `pre-patch` (уязвимая сборка) и `post-patch`.
- Атакующий: Kali Linux в том же виртуальном сегменте (impacket/NetExec/certipy)
  и/или Windows-клиент.
- Для каждой CVE из `docs/cves/` — отдельный прогон с фиксацией команд и
  результата; в репозиторий попадают только реально подтверждённые PoC.
