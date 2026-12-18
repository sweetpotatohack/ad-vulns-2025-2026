# AD / Windows Domain Services — CVE 2025–2026 (research)

Каталог свежих уязвимостей Microsoft Active Directory / Windows Domain Services за 2025–2026 (срез NVD 2026-12-17): полное описание, root cause, как эксплуатировать в лабе и на проде, публичные PoC, фикс/митигация.

> **Только для авторизованного тестирования.** Все CVE публичные и исправленные.

## Состав

- **200 CVE** по 10 компонентам: AD DS — 35, Kerberos — 37, Netlogon — 9, AD CS — 11, AD FS — 26, LDAP — 12, NTLM — 13, Group Policy — 5, Domain Controller — 1, SMB — 51.
- CISA KEV: 3; CVSS >= 9.0: 6; unauth network RCE: 15; с публичным PoC-репо: 20.
- `docs/CATALOG.md` — сводная таблица и приоритеты.
- `docs/cves/<CVE>.md` — по странице на каждый CVE (что/почему/как эксплуатировать/фикс).
- `docs/RECON.md` — как собрать информацию о домене/DC и проверить патч-левел.
- `docs/TESTING-PLAN.md` — план: что тестируем в Docker (Samba/FreeIPA/389ds), что в Windows AD VM, что research-only.
- `docs/WINDOWS-LAB.md` — требования к Windows AD-лабе (VM, сеть, доступы, снапшоты).
- `docs/TZ-WINDOWS-AD-LAB.md` — готовое ТЗ для передачи владельцу хоста (что развернуть и какие доступы выдать).
- `data/ad_cves_2025_2026.json` — машиночитаемый каталог (CVSS, CWE, вектор, ссылки, PoC).
- `scripts/ad_inventory.ps1` — инвентаризация Windows/AD хоста (сборка, hotfix, роли).
- `lab/` — лёгкая AD-совместимая лаба в Docker (Samba AD DC + attacker) для отработки разведки/инструментов; **не** воспроизводит Microsoft CVE (см. `lab/README.md`).
- `scripts/build_docs.py` — генератор документации.

## Про «протестировано» — важно

В этом окружении нет Windows AD-лабы: нет `/dev/kvm`, Windows ISO и Windows-контейнеров, поэтому **динамически протестировать эксплуатации Windows-компонентов AD невозможно**. Все 200 записей имеют статус **research-only**: описания, root cause, условия, ссылки на публичные PoC (у 20 CVE) и план Windows-лабы. Эксплуатации, которые «работают», не публиковались и не заявлялись как проверенные. Для реальной проверки нужна Windows Server VM (AD DS/AD CS/AD FS) со снапшотом до патча.

## Ключевые приоритеты

- **KEV:** `CVE-2026-56155`, `CVE-2025-33073`, `CVE-2025-24054`.
- **Critical 9.x:** `CVE-2026-85844`, `CVE-2026-119958`, `CVE-2026-96252`, `CVE-2026-72982`, `CVE-2026-41089`, `CVE-2025-21311`.
- **Unauth network RCE:** `CVE-2026-119958`, `CVE-2026-70229`, `CVE-2026-72982`, `CVE-2026-72936`, `CVE-2026-69546`, `CVE-2026-69524`, `CVE-2026-62795`, `CVE-2026-62785`, `CVE-2026-49179`, `CVE-2026-57089`, `CVE-2026-49164`, `CVE-2026-41089`, `CVE-2025-50169`, `CVE-2025-26670`, `CVE-2025-26663`.

Подробности — [`docs/CATALOG.md`](docs/CATALOG.md).

