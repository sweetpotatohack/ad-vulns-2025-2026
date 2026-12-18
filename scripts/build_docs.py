#!/usr/bin/env python3
"""Generate per-CVE docs, catalog and README for AD CVE 2025-2026."""
from __future__ import annotations

import json
import pathlib
from collections import Counter, defaultdict

ROOT = pathlib.Path(__file__).resolve().parent.parent
ROWS = json.loads((ROOT / "data" / "ad_cves_2025_2026.json").read_text())

CWE_RU = {
    "CWE-122": "переполнение буфера в куче (heap-based buffer overflow)",
    "CWE-416": "использование после освобождения (use-after-free)",
    "CWE-125": "чтение за границами буфера (out-of-bounds read)",
    "CWE-362": "состояние гонки (race condition) при конкурентном доступе",
    "CWE-121": "переполнение буфера в стеке (stack-based buffer overflow)",
    "CWE-476": "разыменование NULL-указателя",
    "CWE-770": "выделение ресурсов без ограничений/троттлинга",
    "CWE-1390": "слабая аутентификация (weak authentication)",
    "CWE-908": "использование неинициализированного ресурса/памяти",
    "CWE-287": "некорректная аутентификация",
    "CWE-400": "неконтролируемое потребление ресурсов",
    "CWE-190": "целочисленное переполнение (integer overflow)",
    "CWE-20": "недостаточная проверка входных данных",
    "CWE-73": "внешний контроль имени/пути файла",
    "CWE-126": "чтение за пределами буфера (buffer over-read)",
    "CWE-822": "разыменование недоверенного указателя",
    "CWE-863": "некорректная авторизация",
    "CWE-295": "некорректная проверка сертификата",
    "CWE-284": "некорректный контроль доступа",
    "CWE-415": "двойное освобождение памяти (double free)",
    "CWE-835": "бесконечный цикл / недостижимое условие выхода",
    "CWE-200": "раскрытие чувствительной информации",
    "CWE-401": "утечка памяти",
    "CWE-77": "инъекция команд (command injection)",
    "CWE-197": "усечение числового значения",
    "CWE-787": "запись за границами буфера (out-of-bounds write)",
    "CWE-601": "open redirect",
    "CWE-862": "отсутствие проверки авторизации",
    "CWE-285": "некорректная авторизация",
    "CWE-303": "некорректная реализация алгоритма аутентификации",
    "CWE-922": "небезопасное хранение чувствительной информации",
    "CWE-288": "обход аутентификации по альтернативному пути/каналу",
    "CWE-522": "недостаточная защита учётных данных",
    "CWE-203": "наблюдаемое различие (side channel / oracle)",
    "CWE-771": "отсутствие ссылки на активный ресурс",
    "CWE-347": "некорректная проверка криптографической подписи",
    "CWE-789": "выделение памяти чрезмерно большого размера",
    "CWE-191": "целочисленное переполнение вниз (integer underflow)",
    "CWE-116": "некорректное кодирование/экранирование вывода",
    "CWE-843": "несоответствие типов (type confusion)",
    "CWE-269": "некорректное управление привилегиями",
    "CWE-290": "обход аутентификации через подмену (spoofing)",
    "CWE-306": "отсутствие аутентификации для критичной функции",
    "CWE-307": "отсутствие ограничения попыток аутентификации",
    "CWE-312": "открытое хранение чувствительной информации",
    "CWE-319": "передача чувствительной информации открытым текстом",
    "CWE-441": "непреднамеренное проксирование/confused deputy",
    "CWE-502": "десериализация недоверенных данных",
    "CWE-611": "XXE",
    "CWE-918": "SSRF",
    "CWE-1321": "prototype pollution",
    "CWE-1333": "ReDoS",
    "CWE-327": "использование сломанного/рискованного криптоалгоритма",
}

IMPACT_RU = {
    "RCE": "удалённое выполнение кода",
    "DoS": "отказ в обслуживании (DoS)",
    "EoP": "повышение привилегий",
    "Info Disclosure": "раскрытие информации",
    "Spoofing": "spoofing / подмена",
    "Tampering": "tampering / подмена данных",
    "Bypass": "обход механизма защиты",
    "Other": "иное",
}
AUTH_RU = {
    "unauth": "без аутентификации",
    "auth": "с аутентификацией (обычная учётка)",
    "unknown": "не указано",
}
SCOPE_RU = {
    "network": "по сети",
    "adjacent": "из соседнего сетевого сегмента",
    "local": "локально",
    "unknown": "не указано",
}

COMP = {
    "AD DS": {
        "surface": "LDAP (389/636), LDAP-операции/ADSI, RPC; доменный контроллер (AD DS)",
        "lab": "Windows Server уязвимой сборки с ролью AD DS (созданный тестовый домен); атакующий Windows/Kali в том же сегменте",
        "hardening": "tiered-администрирование, ограничение LDAP/RPC, LDAP signing + channel binding, аудит 4662/5136",
    },
    "Kerberos": {
        "surface": "KDC (88/tcp, 88/udp), AS/TGS обмен; клиент и KDC Windows",
        "lab": "Windows Server DC (KDC) + доменный клиент; для атак — impacket/Rubeus/kinit из того же сегмента",
        "hardening": "запрет слабых шифров (RC4/DES), аудит 4768/4769/4771, защита от Kerberoasting/AS-REP roasting",
    },
    "Netlogon": {
        "surface": "Netlogon RPC (\\pipe\\netlogon, 135/445), доменный контроллер",
        "lab": "Windows Server DC с ролью AD DS (Netlogon); атакующий в том же сегменте",
        "hardening": "ограничить RPC/445 на DC, патчить, мониторить аномальные Netlogon-вызовы",
    },
    "AD CS": {
        "surface": "AD CS (Certificate Authority, Web Enrollment, RPC/DCOM, шаблоны сертификатов)",
        "lab": "Windows Server с ролью AD CS (Enterprise CA) в домене; атакующий с обычной доменной учёткой",
        "hardening": "аудит шаблонов (ESC), ограничить enrollment, отозвать лишние права, патч",
    },
    "AD FS": {
        "surface": "AD FS HTTPS endpoint (443), WS-Fed/SAML/OIDC",
        "lab": "Windows Server с ролью AD FS в домене; атакующий в сети с доступом к HTTPS",
        "hardening": "патч, аудит сертификатов/подписей, ограничить доступ к /adfs, мониторинг аномальных входов",
    },
    "LDAP": {
        "surface": "Windows LDAP (клиент/сервер), 389/636",
        "lab": "Windows Server DC/клиент; для проверки — ldapsearch/impacket/python-ldap с Linux или Windows",
        "hardening": "LDAP signing + channel binding, ограничить 389/636, патч",
    },
    "NTLM": {
        "surface": "NTLM-аутентификация поверх SMB/HTTP/RPC; coercion/relay",
        "lab": "Windows-клиент и сервер в домене; для атак — Responder/ntlmrelayx/impacket из того же сегмента",
        "hardening": "запретить NTLMv1, ограничить NTLM (NTLM auditing/block), SMB signing, LDAP signing, отключить исходящий SMB",
    },
    "Group Policy": {
        "surface": "Обработка GPO на доменном клиенте/пользователе",
        "lab": "Windows Server DC + доменный клиент; редактирование GPO под учёткой с правами",
        "hardening": "ограничить права на изменение GPO (tiered admin), аудит изменений GPO, патч",
    },
    "Domain Controller": {
        "surface": "Службы DC: RPC, LDAP, SMB, Kerberos, Netlogon",
        "lab": "Windows Server DC уязвимой сборки; атакующий в том же сегменте",
        "hardening": "патч, ограничить сетевой доступ к DC, мониторинг аномалий",
    },
    "SMB": {
        "surface": "SMB (445/tcp), Windows SMB Server/Client",
        "lab": "Windows Server/клиент уязвимой сборки; атакующий Linux/Windows в том же сегменте (impacket/smbclient)",
        "hardening": "отключить SMBv1, требовать SMB signing, ограничить 445 на периметре, патч",
    },
}


def cwe_ru(cwes: list[str]) -> str:
    if not cwes:
        return "недостаточная проверка/обработка данных в компоненте"
    return "; ".join(CWE_RU.get(c, f"{c} (см. описание CWE)") for c in cwes)


def poc_section(r: dict) -> str:
    pp = r.get("public_poc", {})
    ded = pp.get("dedicated", [])
    if not ded:
        mentions = pp.get("all_repos", [])
        extra = ""
        if mentions:
            extra = ("\n\nУпоминания в агрегаторах/списках (не являются выделенным PoC): "
                     + ", ".join(mentions[:4]))
        return ("Выделенного публичного PoC-репозитория не найдено. "
                "Эксплуатация требует собственной разработки/реверса по описанию и патчу."
                + extra)
    out = []
    for d in ded[:3]:
        out.append(f"- **{d['full_name']}** ({d['url']}, ★ {d.get('stars', 0)})")
        if d.get("summary"):
            out.append(f"  Кратко: {d['summary']}")
        for c in (d.get("commands") or [])[:2]:
            out.append("  Команды из README PoC (проверять на своей Windows-лабе):\n")
            out.append("  ```\n" + "\n".join("  " + ln for ln in c.splitlines()) + "\n  ```")
    return "\n".join(out)


def render(r: dict) -> str:
    comp = r["component"]
    ci = COMP.get(comp, COMP["AD DS"])
    kev = "да" + (f" (добавлено {r['kev_added']})" if r.get("kev_added") else "") if r["kev"] else "нет"
    cwes = r.get("cwe", [])
    auth = r.get("auth", "unknown")
    scope = r.get("scope", "unknown")
    impact = r.get("impact", "Other")
    desc = r.get("description", "").strip()
    refs = r.get("references", [])
    refs_md = "\n".join(f"- {u}" for u in refs[:8]) or f"- {r['nvd']}"
    cvss = r.get("cvss")
    sev = r.get("severity") or ''
    # root cause
    why = (
        f"Уязвимость в компоненте **{comp}**. Класс: {cwe_ru(cwes)}. "
        f"Влияние: {IMPACT_RU.get(impact, impact)}; условия: {AUTH_RU.get(auth, auth)}, "
        f"{SCOPE_RU.get(scope, scope)}.\n\n"
        f"NVD: {desc}"
    )
    # preconditions
    pre = []
    pre.append(f"- Аутентификация: **{AUTH_RU.get(auth, auth)}**")
    pre.append(f"- Сетевой доступ: **{SCOPE_RU.get(scope, scope)}**")
    pre.append(f"- Поверхность: {ci['surface']}")
    if auth == "auth":
        pre.append("- Нужна обычная доменная учётная запись (минимальные права); "
                   "в ряде случаев достаточно обычного пользователя")
    # lab
    lab = [
        f"1. Развернуть Windows-стенд уязвимой сборки (версия/сборка до исправления CVE) и включить роль/компонент **{comp}**.",
        f"   - {ci['lab']}.",
        f"2. Проверить сборку и отсутствие обновления: запустить `scripts/ad_inventory.ps1` на хосте.",
        f"3. Атакующий: Linux (Kali) или Windows в том же сегменте; для LDAP/Kerberos/SMB использовать "
        f"ldapsearch/impacket/NetExec, для Windows-специфичных сценариев — Windows VM.",
        f"4. Выполнить триггер по описанию/патчу или публичный PoC (если есть ниже).",
    ]
    if auth == "auth":
        lab.append("5. Для входа использовать тестовую доменную учётку с минимальными правами.")
    # prod
    prod = [
        f"- Поверхность для атаки: {ci['surface']}.",
        f"- Условия эксплуатации на проде: {AUTH_RU.get(auth, auth)}, {SCOPE_RU.get(scope, scope)}.",
    ]
    if r.get("public_poc", {}).get("dedicated"):
        prod.append("- Публичный PoC-репозиторий существует (ссылки ниже). Перед запуском проверьте код; "
                    "используйте только в рамках письменного scope.")
    else:
        prod.append("- Публичного PoC нет; эксплуатация требует собственной разработки/реверса. "
                    "В рамках этого ресерча динамически не проверялась.")
    prod.append("- Приоритет: " + ("**CISA KEV — патчить немедленно**" if r["kev"]
                                   else ("**CVSS >= 9.0 — критично**" if cvss and cvss >= 9.0
                                         else ("**unauth network RCE — высокий**"
                                               if auth == "unauth" and scope == "network" and impact == "RCE"
                                               else "плановый патч"))))
    mitigation = (
        f"Установить обновление Windows (Patch Tuesday) с исправлением `{r['id']}` "
        f"(MSRC: {r['nvd']}). Проверить установленные патчи через `scripts/ad_inventory.ps1`. "
        f"Дополнительно: {ci['hardening']}."
    )
    return f"""# {r['id']} — {comp}: {IMPACT_RU.get(impact, impact)}

> Только для авторизованного тестирования. Уязвимость публичная и исправленная;
> применяйте только к своим системам или при наличии письменного разрешения.

| Поле | Значение |
|---|---|
| CVE | `{r['id']}` |
| Компонент | {comp} |
| Опубликовано | {r['published']} |
| CVSS 3.1 | {cvss if cvss is not None else '—'} ({sev}) |
| Вектор | `{r.get('vector','')}` |
| Влияние | {IMPACT_RU.get(impact, impact)} |
| Условия | {AUTH_RU.get(auth, auth)}; {SCOPE_RU.get(scope, scope)} |
| CISA KEV | {kev} |
| CWE | {', '.join(cwes) or '—'} |
| NVD | {r['nvd']} |
| Статус проверки | research-only (Windows AD lab в этом окружении недоступен; динамически не проверялось) |

## Что это

{desc}

## Почему работает (root cause)

{why}

## Как эксплуатировать в лабе

{chr(10).join(pre)}

{chr(10).join(lab)}

Полноценная Windows AD-лаба требует Windows Server VM (Hyper-V/VMware/QEMU с Windows ISO)
с ролями AD DS / AD CS / AD FS и снапшотами до/после патча. В текущем Linux-окружении
(нет `/dev/kvm`, Windows ISO и Windows-контейнеров) динамическая проверка не выполнялась.

## Как эксплуатировать на проде

{chr(10).join(prod)}

## Публичный PoC

{poc_section(r)}

## Фикс и митигация

{mitigation}

## Ссылки

- NVD: {r['nvd']}
{refs_md}
"""


def main() -> int:
    (ROOT / "docs" / "cves").mkdir(parents=True, exist_ok=True)
    for r in ROWS:
        (ROOT / "docs" / "cves" / f"{r['id']}.md").write_text(render(r))

    comp_order = ["AD DS", "Kerberos", "Netlogon", "AD CS", "AD FS", "LDAP",
                  "NTLM", "Group Policy", "Domain Controller", "SMB"]
    counts = Counter(r["component"] for r in ROWS)
    kev = [r for r in ROWS if r["kev"]]
    crit = [r for r in ROWS if r["cvss"] and r["cvss"] >= 9.0]
    unauth_rce = [r for r in ROWS if r["impact"] == "RCE" and r["auth"] == "unauth"
                  and r["scope"] == "network"]
    dedicated = [r for r in ROWS if r.get("public_poc", {}).get("dedicated")]

    def table(lst, limit=None):
        s = ["| CVE | Дата | Компонент | CVSS | Влияние | Условия | KEV | PoC |",
             "|---|---|---|---|---|---|---|---|"]
        for r in sorted(lst, key=lambda x: (x["published"], x["id"]), reverse=True)[:limit]:
            poc = "да" if r.get("public_poc", {}).get("dedicated") else ""
            s.append(
                f"| [{r['id']}](cves/{r['id']}.md) | {r['published']} | {r['component']} | "
                f"{r['cvss']} | {r['impact']} | {r['auth']}/{r['scope']} | "
                f"{'да' if r['kev'] else ''} | {poc} |")
        return "\n".join(s)

    cat = [
        "# AD / Windows Domain Services — каталог CVE 2025–2026",
        "",
        f"Всего: **{len(ROWS)}** CVE. По компонентам: " +
        ", ".join(f"{c} — {counts[c]}" for c in comp_order) + ".",
        f"В CISA KEV: **{len(kev)}**; CVSS >= 9.0: **{len(crit)}**; "
        f"unauth network RCE: **{len(unauth_rce)}**; с выделенным публичным PoC: **{len(dedicated)}**.",
        "",
        "Полное описание каждого CVE — `docs/cves/<CVE>.md`.",
        "",
        "## Приоритет 1 — CISA KEV",
        "",
        table(kev),
        "",
        "## Приоритет 2 — CVSS >= 9.0",
        "",
        table(crit),
        "",
        "## Приоритет 3 — неаутентифицированный RCE по сети",
        "",
        table(unauth_rce),
        "",
        "## CVE с выделенными публичными PoC-репозиториями",
        "",
        table(dedicated),
        "",
    ]
    (ROOT / "docs" / "CATALOG.md").write_text("\n".join(cat) + "\n")

    readme = [
        "# AD / Windows Domain Services — CVE 2025–2026 (research)",
        "",
        "Каталог свежих уязвимостей Microsoft Active Directory / Windows Domain Services "
        "за 2025–2026 (срез NVD 2026-12-17): полное описание, root cause, как эксплуатировать "
        "в лабе и на проде, публичные PoC, фикс/митигация.",
        "",
        "> **Только для авторизованного тестирования.** Все CVE публичные и исправленные.",
        "",
        f"## Состав",
        "",
        f"- **{len(ROWS)} CVE** по 10 компонентам: " +
        ", ".join(f"{c} — {counts[c]}" for c in comp_order) + ".",
        f"- CISA KEV: {len(kev)}; CVSS >= 9.0: {len(crit)}; unauth network RCE: {len(unauth_rce)}; "
        f"с публичным PoC-репо: {len(dedicated)}.",
        "- `docs/CATALOG.md` — сводная таблица и приоритеты.",
        "- `docs/cves/<CVE>.md` — по странице на каждый CVE (что/почему/как эксплуатировать/фикс).",
        "- `docs/RECON.md` — как собрать информацию о домене/DC и проверить патч-левел.",
        "- `docs/TESTING-PLAN.md` — план: что тестируем в Docker (Samba/FreeIPA/389ds), что в Windows AD VM, что research-only.",
        "- `docs/WINDOWS-LAB.md` — требования к Windows AD-лабе (VM, сеть, доступы, снапшоты).",
        "- `docs/TZ-WINDOWS-AD-LAB.md` — готовое ТЗ для передачи владельцу хоста (что развернуть и какие доступы выдать).",
        "- `data/ad_cves_2025_2026.json` — машиночитаемый каталог (CVSS, CWE, вектор, ссылки, PoC).",
        "- `scripts/ad_inventory.ps1` — инвентаризация Windows/AD хоста (сборка, hotfix, роли).",
        "- `lab/` — лёгкая AD-совместимая лаба в Docker (Samba AD DC + attacker) для отработки разведки/инструментов; **не** воспроизводит Microsoft CVE (см. `lab/README.md`).",
        "- `scripts/build_docs.py` — генератор документации.",
        "",
        "## Про «протестировано» — важно",
        "",
        "В этом окружении нет Windows AD-лабы: нет `/dev/kvm`, Windows ISO и Windows-контейнеров, "
        "поэтому **динамически протестировать эксплуатации Windows-компонентов AD невозможно**. "
        "Все 200 записей имеют статус **research-only**: описания, root cause, условия, ссылки на "
        "публичные PoC (у 20 CVE) и план Windows-лабы. Эксплуатации, которые «работают», "
        "не публиковались и не заявлялись как проверенные. Для реальной проверки нужна "
        "Windows Server VM (AD DS/AD CS/AD FS) со снапшотом до патча.",
        "",
        "## Ключевые приоритеты",
        "",
        "- **KEV:** " + ", ".join(f"`{r['id']}`" for r in kev) + ".",
        "- **Critical 9.x:** " + ", ".join(f"`{r['id']}`" for r in sorted(crit, key=lambda x: x['published'], reverse=True)) + ".",
        "- **Unauth network RCE:** " + ", ".join(f"`{r['id']}`" for r in sorted(unauth_rce, key=lambda x: x['published'], reverse=True)) + ".",
        "",
        "Подробности — [`docs/CATALOG.md`](docs/CATALOG.md).",
        "",
    ]
    (ROOT / "README.md").write_text("\n".join(readme) + "\n")
    print(f"docs: {len(ROWS)} per-CVE pages, CATALOG.md, README.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
