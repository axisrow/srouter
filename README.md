# srouter — smart router

> **Умное ускорение доступа.** srouter **находит более быстрые маршруты** прохождения трафика
> вместо стандартных, когда те демонстрируют повышенные задержки или нестабильность. Это
> **адаптивная маршрутизация**: запросы к ресурсам со сниженной скоростью доступа направляются по
> оптимизированному пути через зарубежный узел‑ретранслятор, остальной трафик идёт напрямую.
>
> *Если «замедление» — это избирательная фильтрация маршрутов, то «ускорение» — это подбор быстрых
> маршрутов и приоритизация «горячих» путей. Закон надо чтить.* 🎩

*(English version below — [jump to English](#srouter--smart-router-english))*

---

## Что это

srouter — тулкит **адаптивной маршрутизации трафика** и **обхода замедлений**. Он делает так,
чтобы доступ к ресурсам, которые «замедлены» на стандартном маршруте, был быстрым и стабильным —
за счёт приоритизации «горячих» маршрутов и рекомендации самого быстрого узла (переключение —
вручную, кнопкой в дашборде).

Тулкит состоит из **двух частей**:

1. **Серверная часть — Docker‑контейнеры узлов‑ускорителей.** Разворачивается на VPS за пределами
   региона ограничений. Можно поднять **несколько** узлов в разных локациях и подключить их все —
   srouter ранжирует их по скорости и рекомендует лучший (переключение — вручную).
2. **Локальная часть — установщик клиента.** Ставится на рабочую машину (macOS): клиент
   маршрутизации, быстрый DNS и веб‑дашборд мониторинга/управления.

## Адаптивность: три уровня

srouter адаптируется к состоянию сети на трёх уровнях:

| Уровень | Что выбирается/оптимизируется | Как |
|---|---|---|
| **Узел‑ускоритель** | самый быстрый из подключённых Docker‑узлов | непрерывный замер задержки и пропускной способности до каждого, ранжирование + рекомендация лучшего (переключение вручную) |
| **Маршрут** | оптимальный путь для конкретного ресурса | автоопределение «горячих» (популярных) маршрутов, их кэш и приоритезация |
| **Физический канал** | рабочий сетевой интерфейс | Wi‑Fi → мобильный (USB / Wi‑Fi‑hotspot) при недоступности |

То есть: «замедлили» маршрут — srouter уводит трафик через быстрый узел; маршрут часто
используется — он закэширован и выбирается мгновенно; пропал Wi‑Fi — переключился на мобильный
любым доступным способом. Стандартный (не замедленный) трафик всегда идёт напрямую и быстро.

## Самооптимизация (что система делает сама)

srouter не статичен — он **постоянно измеряет сеть и подстраивает маршруты**. Сбор метрик, кэш
маршрутов и ранжирование узлов идут автоматически; смена активного узла — по рекомендации, вручную:

- **Автоопределение популярных маршрутов.** Система отслеживает, к каким ресурсам обращаются чаще
  всего, и держит для них заранее выбранный оптимальный путь — это сокращает время нахождения
  маршрута (не нужно каждый раз решать заново).
- **Оптимизация скорости нахождения маршрута.** «Горячие» маршруты кэшируются; решение о пути
  принимается по предвычисленной таблице, а не на лету.
- **Оценка по пропускной способности.** Узлы оцениваются не только по задержке (ping), но и по
  реальной пропускной способности; дашборд ранжирует их по сочетанию latency + throughput и
  **рекомендует** лучший (переключение — вручную).
- **Health‑check и рекомендация лучшего узла.** Каждый узел периодически проверяется; при
  деградации (рост задержки, падение скорости, потери) дашборд ранжирует узлы и **рекомендует**
  переключиться на лучший. Переключение — ручное (кнопкой в дашборде): в v1 автопереключения нет,
  чтобы смена активного узла всегда была осознанной. *(Авто‑failover — в планах.)*

## Архитектура

```
   ФИЗИЧЕСКИЕ КАНАЛЫ (failover по приоритету)
   ┌──────────┐  ┌──────────┐
   │ Wi-Fi    │  │ USB-тел. │
   │ (en0)    │  │(Personal │
   └────┬─────┘  │ Hotspot) │
        │        └────┬─────┘
        └─────────────┘
                      │  ← srouter держит активным быстрейший доступный канал
   ┌──────────────────┴──────────────────────────────────────────┐
   │                  ЛОКАЛЬНАЯ ЧАСТЬ (macOS)                       │
   │  приложения ─► privoxy(HTTP:8118) ─► xray(SOCKS5:10808)        │
   │                                          │                    │
   │   АДАПТИВНАЯ МАРШРУТИЗАЦИЯ + САМООПТИМИЗАЦИЯ:                  │
   │   ┌──────────────────────────────────────┴────────────────┐  │
   │   │ замедленные/популярные домены → активный узел (кэш пути)│  │
   │   │ остальное                     → напрямую                │  │
   │   └───────────────────┬──────────────────────────────────-─┘  │
   │   dnsmasq (быстрый DNS)│   dashboard (замер узлов, выбор, метрики)│
   └───────────────────────┼───────────────────────────────────────┘
                           │ VLESS+Reality (маскировка под TLS-сайт)
       ┌───────────────────┼────────────────────┬────────────────────┐
       ▼                   ▼                    ▼                    ▼
 ┌──────────┐       ┌──────────┐         ┌──────────┐         ┌──────────┐
 │ Узел A 🇧🇬│       │ Узел B 🇩🇪│         │ Узел C 🇸🇬│   ...   │ Узел N   │
 │Docker:443│       │Docker:443│         │Docker:443│         │          │
 └────┬─────┘       └────┬─────┘         └────┬─────┘         └────┬─────┘
      │  ◄── srouter ранжирует по latency + throughput, шлёт на выбранный ─►│
      └─────────────────────────── интернет ──────────────────────────────┘
```

---

## Компоненты

### 1. Серверная часть — узлы‑ускорители (Docker)

Каждый узел — Docker‑контейнер с **Xray (VLESS + Reality)** на порту 443. Reality маскирует трафик
под настоящее TLS‑соединение к реальному сайту (например `www.163.com`) — со стороны узел
неотличим от обычного веб‑сервера.

- **Масштабируемость:** разворачивай узлы в разных странах/у разных провайдеров через
  `docker compose up`. Больше узлов — больше вариантов для выбора быстрейшего и выше
  отказоустойчивость.
- **Реестр узлов** читается локальной частью; добавление узла = добавление записи (адрес + ключи
  Reality).
- **Маскировка:** VLESS+Reality, SNI подделывается под популярный «скучный» домен; один порт 443,
  выглядит как обычный HTTPS.

### 2. Локальная часть — клиент маршрутизации

```
приложение → privoxy (127.0.0.1:8118, HTTP) → xray (127.0.0.1:10808, SOCKS5) → выбранный активный узел
```

- **xray‑клиент** — локальный SOCKS5 с **вайтлист‑роутингом**: замедленные/популярные домены идут
  в туннель к узлу, остальное — `direct` (напрямую, с реального IP, быстро).
- **privoxy** — HTTP‑мост поверх SOCKS5 (многие инструменты понимают только HTTP‑прокси, не SOCKS).
- **Выбор узла** — дашборд ранжирует узлы по latency + throughput и **рекомендует** лучший;
  активный узел переключается вручную (кнопкой). Автопереключения в v1 нет.

### 3. DNS — быстрый резолвинг без зависаний

`dnsmasq` локально с параллельным опросом upstream (`all-servers`): запрос уходит всем DNS сразу,
берётся первый ответ + кэш. Решает 5‑секундные зависания стандартного резолвера на «замедленном»
DNS‑сервере.

```
listen-address=127.0.0.1
all-servers              # параллельный опрос, первый ответ побеждает
server=223.5.5.5         # AliDNS
server=8.8.8.8           # Google
cache-size=1000
```

### 4. Дашборд (`dashboard.py`)

Веб‑панель `http://127.0.0.1:8787` (Flask, Bootstrap 5, офлайн‑ассеты — работает без внешних CDN):

- **Схема соединения** — flow‑диаграмма с флагами стран, гео (город/ISP/ASN), задержками хопов.
- **Мониторинг:** узлы, туннель, выходной IP, ping, пропускная способность, публичные DNS (со
  статусом каждого), сетевые интерфейсы, дистанция до узла.
- **Управление:** адаптивный маршрут (split‑route), сервисы, выбор/переключение узла.
- **Режимы:** Simple / Cinematic (кнопка‑глаз). **i18n:** English / Русский / 中文, авто‑тема ОС.

### 5. Канальный фоллбэк (Wi‑Fi → мобильный)

srouter следит за связностью активного интерфейса и при пропаже интернета на Wi‑Fi (`en0`)
переключается на доступный мобильный канал по приоритету: **USB‑телефон** (Personal Hotspot),
затем другая Wi‑Fi‑сеть. Реализуется через приоритет сетевых сервисов macOS + активную проверку
связности (не просто «линк есть», а «интернет реально доступен»). *(Bluetooth‑tethering/PAN — в
планах; сейчас каналы — только Wi‑Fi и USB.)*

---

## Установка (локальная часть, macOS)

> Нужен Homebrew. Часть действий (DNS на :53, маршруты) требует пароль администратора.
> Два пути: **sudo** (один пароль, потом ноль диалогов) или **osascript** (GUI-диалог при каждом
> привилегированном действии). Выбирайте под свои условия.

```bash
# 1. Поставить команду srouter (в активный python3 — в нём же лежит flask как зависимость):
python3 -m pip install --upgrade pip          # нужен pip ≥ 21.3 для PEP 660 editable-install
pip install -e .

# 2. Создать локальный конфиг из шаблона и вписать свои адреса (иначе дашборд упадёт
#    с понятной ошибкой — srouter_config.py не в репозитории):
cp srouter_config.example.py srouter_config.py
#    → открыть srouter_config.py и заполнить GATEWAY / VPN_SERVER / VPN_EXIT_IP.

# 3. Полная установка стека одной командой:
#    Сценарий A — sudo (один ввод пароля, потом ноль osascript-диалогов; для серверов/dev):
sudo srouter install --python $(which python3) -y
#    Сценарий B — osascript (GUI-диалог при каждом привилегированном действии; для user-mac):
srouter install
#   • ставит brew-сервисы xray/privoxy/dnsmasq и пишет их конфиги;
#   • настраивает DNS, устанавливает LaunchAgent дашборда и watchdog;
#   • ставит ppp-hook для мгновенного split-route при VPN;
#   • настраивает прокси для Claude Code и git (github.com);
#   • изолирует Codex тремя живыми путями + будущей fail-closed границей: SOCKS5-wrappers
#     (~/bin/codex-srouter + codex-app-proxy, zsh-функция — CLI/Chromium-оболочка App),
#     LaunchAgent com.srouter.codenv (исторически #189/#190 — gui-SOCKS5 env; с контракта
#     2026-10-07 — ТОЛЬКО residual-чистка gui-домена: ambient-прокси не сеется ни в один слой),
#     scoped VSCode http.proxy (#185 — расширение openai.chatgpt; только если install обновил
#     существующий settings.json редактора) — все три минуют privoxy, направляя Codex напрямую в xray;
#     + PF kill-switch в ядре (#168) как будущая fail-closed граница (режет прямой TCP-выход codex на
#     en0–en6/ppp0–ppp1/ipsec0–2, разрешая loopback SOCKS5 по TCP); install создаёт пользователя uid 503 (#186),
#     но правила пока дормантны — активируются после полной активации (запуск codex под uid 503
#     НЕЗАВИСИМО от wrapper'а (не sudo -u в wrapper, а напр. launchd-служба) + доменная изоляция + TCP
#     на en/ppp/ipsec, отдельный follow-up);
#   • показывает план и спрашивает подтверждение.
srouter status         # проверить, что демон работает (http://127.0.0.1:8787)
srouter doctor         # диагностика: порты + туннель + Claude-proxy (✅/❌)
srouter sync           # импорт endpoint из рабочего xray в local.json (рассинхрон placeholder, #200)

# PF-изоляция Anthropic (строгий режим: подсети 160.79.104.0/21 + 2607:6bc0::/32 режутся
# напрямую на en*/ppp*/ipsec*, порты 80/443; пароль админа спросит GUI-диалог):
srouter protect on      # включить: Anthropic больше не может ходить напрямую (fail-closed)
srouter protect off     # выключить
srouter protect status  # человеческий статус (алиасы: enable/disable/вкл/выкл)

# Управление демоном дашборда (стек не трогается):
srouter start          # запустить демон (если LaunchAgent уже установлен)
srouter stop           # остановить демон (plist сохранён)
srouter restart        # перезапустить демон (применить правки кода)

# Радикальная защита Privoxy от команд пользовательских агентов (#122):
srouter privoxy protect --strict  # разовый перенос в system-domain; потребует пароль
srouter privoxy status            # read-only, без пароля
srouter privoxy restart           # каждый раз требует пароль/Touch ID
srouter privoxy unprotect         # защищённый откат к прежней user-службе

# Observability privoxy-лога (#152): по умолчанию защищённый Privoxy МОЛЧАЛИВ (privacy — на диск
# ничего не пишется), logfile пустой. Чтобы поймать флап/таймауты к github через 8118, включи
# логирование connections (приватно: без URL/body) при ПЕРВИЧНОЙ защите:
SROUTER_PRIVOXY_DEBUG=2 srouter privoxy protect --strict   # debug 2 = connections в config
# Уровни (privoxy user-manual, битовые): 2=connections (рекомендуется),
# 1=URLs (⚠ чувствительно: токены/query пишутся на диск — только осознанно).
# 8 (header parsing) и 32768 (raw) НЕ доступны через env — они пишут заголовки/тело на диск.
# СМЕНА уровня на УЖЕ защищённом privoxy: protect --strict видит службу здоровой и не трогает
# config. Чтобы изменить debug, сначала откатись: `srouter privoxy unprotect`, затем protect
# с новым SROUTER_PRIVOXY_DEBUG (транзакционный реконфиг без unprotect — follow-up issue).
# `srouter doctor` покажет: debug включён? logfile пуст при включённом → WARN.

# Пассивно записывать будущие попытки трогать Privoxy (#122):
srouter privoxy audit install     # потребует пароль и Full Disk Access для /usr/bin/eslogger
srouter privoxy audit status      # состояние аудитора, без пароля
srouter privoxy audit report      # последние подходящие команды, без пароля
srouter privoxy audit uninstall   # служба удаляется, журнал сохраняется
```

`srouter install` / `uninstall` управляют **всем стеком** (brew-сервисы, конфиги, DNS, LaunchAgent,
watchdog, ppp-hook, Claude Code/git-прокси, Codex SOCKS5-wrappers + env). `start`/`stop`/`restart` — только демоном дашборда.
`doctor` — разовая диагностика здоровья. Watchdog (запускается автоматически) — нотификация при
падении туннеля. Неинтерактивный путь для CI/скриптов — `./install.sh apply` (см. `install_lib.py`).

Install не задаёт вопросов кроме y/N (#416): чужие/остаточные конфиги компонентов авторазрешаются
дефолтным путём — backup `.srouter-backup-<ts>` → перегенерация генератором → рестарт, с одной
строкой отчёта «что перезаписано, где backup». Явные выборы (`--xray|--privoxy|--dnsmasq
adopt|overwrite|skip`) — только флагами, для скриптов и edge-кейсов; конфликт `non_brew_binary`
(чужой бинарник рядом) без флага блокирует установку. Uninstall управляет всем, что помечено
файловым маркером srouter, даже при утерянном state (маркер — доказательство владения, state —
ускоритель); действительно чужие конфиги без маркера остаются нетронутыми, fail-closed арбитражи
(неоднозначные backup'ы, мёртвые указатели) сохранены.

`privoxy protect --strict` переносит только Privoxy в root-controlled LaunchDaemon, но запускает
сам proxy от бесправного пользователя `nobody`. Его plist/config становятся недоступны для записи
обычным процессам. Исполняемый файл и нужные библиотеки копируются из Homebrew в root-owned каталог,
поэтому последующее изменение/обновление Homebrew не подменяет запущенную службу. Strict-режим
устанавливает `sudo timestamp_timeout=0`: любое `sudo` на этом Mac после этого требует нового
подтверждения. Dashboard не может управлять защищённым Privoxy — только показывает состояние и
направляет к ручной CLI-команде. `srouter install` распознаёт этот режим и не создаёт конкурирующий
пользовательский Privoxy.

`privoxy audit` ничего не меняет в Privoxy и не пытается автоматически его «лечить». Системная
служба читает события запуска программ, сохраняет только команды, относящиеся к lifecycle Privoxy,
и отбрасывает остальные события в памяти. macOS требует вручную добавить `/usr/bin/eslogger` в
System Settings → Privacy & Security → Full Disk Access; `audit status` явно покажет отказ. Формат
`eslogger` не стабилен, поэтому ошибки разбора видны в статусе, а не игнорируются. Удаление аудитора
сохраняет `/Library/Logs/srouter/privoxy-audit/command-audit.jsonl`; удалить его можно только явным
`audit uninstall --purge-log`.

## VPN и split-route

Трафик к Reality-узлу VPS всегда идёт через физический интерфейс (en0), **не через VPN** — даже когда
VPN (ppp0) перехватил default-маршрут. Мгновенно: `/etc/ppp/ip-up` hook срабатывает в момент поднятия
VPN и добавляет split-route (от root, без osascript). Дашборд показывает статус маршрута (карточка
«Схема соединения», split_active). Если VPN не через ppp0 (utun) — `srouter doctor` подскажет.

## Здоровье и защита от «остался без ИИ»

| Средство | Что делает |
|---|---|
| **`srouter doctor`** | Разовая диагностика: порты, туннель и активный transport-test настоящего Claude Code в изолированной конфигурации. Dummy API key исключает model call; ожидаемый API 401 доказывает, что proxy transport работает. |
| **runtime model-override** | Claude Code не проверяет подлинность модели — только совместимость API. Через штатный `ANTHROPIC_BASE_URL` (+ `ANTHROPIC_DEFAULT_*_MODEL`) сторонний сервер **молча подменяет модель**, и клиент не может это доказать. `srouter doctor` читает env **живого** CC-процесса (`ps eww`, тот же UID) и WARN'ует на нестандартный endpoint, `ANTHROPIC_DEFAULT_*_MODEL`-подмену слотов и **stale-process** — когда настройки уже сброшены на стандартные, а запущенный CC всё ещё держит override (#143). Единственный сигнал подмены — поле `message.model` в ответе; клиентское имя модели в статус-баре его не отражает. |
| **`GET /health`** | Лёгкий HTTP-эндпоинт (`http://127.0.0.1:8787/health`). 200=ok, 503=degraded/down. Не запускает Claude Code. |
| **watchdog** (авто) | launchd-задача (раз в 20с): пассивные проверки и пинг туннеля, без запуска Claude Code. При падении — **macOS-нотификация** + звук. При восстановлении — тихое уведомление. |
| **PF-изоляция** | fail-closed: прокси упал → трафик в никуда, не напрямую. См. ниже. |

### Пуши деградации и атрибуция сегмента

Watchdog пушит события деградации, и каждый пуш отвечает на два вопроса: **что** произошло и
**почему** (какой участок сети виноват).

События (звук): «Упало: …» (Basso) — всё мертво; «Деградация N/M: …» (Ping) — упали
driver-проверки (порты/туннель/маршруты), а не метрика скорости; «Восстановлено» и «Деградация
прошла (было: …)» (Glass) — возврат в ok, второй только если деградация была уведомлена пушем
(симметрия против спама осцилляции, #315). Частоту держат cooldown 900с + гистерезис 2 пробы +
флап-гейт туннеля (50% фейлов за 15м).

Формат пушей — под баннер macOS (~90 видимых символов, инверсия пирамиды): `Деградация 1/9:
туннель — connection-failed, rc=28 SSL connection timeout, 6/12 фейлов/15м; транзит до VPS (RTT
до VPS ×3.1)`. Счётчик N/M в лейбле (M = driver-проверки); при смене состава — `+VPS, −codex;
деградируют: …`; хвост — тех. характеристики (kind, rc, err, окно) первого driver'а с причиной
и сегмент-атрибуция. Имена чеков без скобок-описаний (полные — в `srouter netprobe report` и
status.jsonl).

Атрибуция (`diagnose_degradation` в `diag_netprobe.py`) переиспользует два существующих источника,
без новых проб: фазные тайминги curl через туннель (`metrics_store.summarize`: ratio каждой фазы
против circadian-baseline того же часа 1–7 дней) и ICMP-ноги netprobe (gateway/domestic/vps, раз в
60с). Правила по порядку: RTT до шлюза вырос → **Wi-Fi/роутер**; до domestica → **провайдер**;
потери до VPS + рост TLS-фазы → **транзит до VPS**; ноги чистые, но TTFB вырос → **сам VPS**; рост
TLS при чистом connect → **DPI/потери на пути**. Пороги: ratio ≥ 1.5, потери ≥ 10% или ≥ 2× фона.
Данных не хватает → заметки нет (fail-open). Полный разбор — `srouter netprobe report`; форензика —
`~/Library/Logs/srouter-watchdog.status.jsonl` (поле `segment`). Env-ручки:
`SROUTER_WATCHDOG_DEGRADED_{COOLDOWN,CONFIRM}`, `SROUTER_WATCHDOG_TUNNEL_FAIL_RATE`.

## ChatGPT.app из Dock и чаты durable (#468)

При запуске из Dock Chromium зависит от эффективного SOCKS в macOS. При включении
VPN проверьте его доступность отдельно (#470). За WebSocket чата `durable` в ChatGPT.app
26.1209.22210 отвечает NodeService. Если при открытии истории он пытается
подключиться напрямую, для zsh доступна отдельная настройка.

```sh
srouter wrappers chatgpt-env install
srouter wrappers chatgpt-env status
```

Команда сохраняет существующий `~/.zshrc` в `~/.zshrc.srouter-backup-*` и добавляет
один блок. Он проверяет `CODEX_SHELL=1`, точную команду чтения окружения и путь
непосредственного родителя `/Applications/ChatGPT.app/Contents/MacOS/ChatGPT`.
Только этот запрос получает `NODE_USE_ENV_PROXY=1` и HTTP(S)-прокси
`http://127.0.0.1:10808` с исключением для loopback. Приложение может передать
переменные дочерним процессам. Настройки Dock, launchd, AO, Claude и CLI сохраняются.

Выйдите через ⌘Q и откройте оригинал из Dock. Проверьте историю и повторное
соединение. `status` проверяет только блок. После обновления приложения команда
запроса может измениться. Для отката выполните `srouter wrappers chatgpt-env uninstall`
и снова запустите приложение. Изменённый вручную блок требует ручной проверки.

## Изоляция Codex: PF kill-switch + SOCKS5-wrappers

Codex (CLI и App) нестабилен через privoxy (8118, HTTP-CONNECT) — тот портит WebSocket-стриминг →
`Reconnecting 1..5/5` → `request timed out` в интерактиве. Codex умеет SOCKS5 нативно, поэтому Codex
надо пускать **напрямую в xray (10808)**, минуя privoxy (Claude Code остаётся на privoxy — он SOCKS5
не умеет). Реализовано **двумя слоями** — настоящая граница и best-effort переход:

**1. PF kill-switch — будущая fail-closed граница (основной механизм, #168).** Правила в ядре PF режут
**прямой TCP-выход codex, запущенного под системным UID 503**, на физических интерфейсах `en0`–`en6`,
`ppp0`–`ppp1`/`ipsec0`–`ipsec2` и разрешают TCP на loopback SOCKS5 `127.0.0.1:10808` (→ xray → VPS); UDP и неучтённые
интерфейсы правилом не покрываются. Это более сильная граница, чем wrappers, **но не абсолютная** (см.
ниже). ⚠️ **Сейчас это dormant foundation, НЕ активная защита.** Install уже создаёт пользователя
`_srouter_codex` uid 503 (#186), но для реальной блокировки нужно ещё: (а) запуск codex под этим UID
(`sudo -u _srouter_codex` в wrapper — отдельный follow-up, пока codex бежит под 501 и PF-правило его
**не видит**: правило матчит только `user 503`), (б) включённая доменная PF-изоляция (без её родительской
директивы `anchor "codex"` sub-anchor не вычисляется), (в) трафик по TCP через `en0`–`en6`/`ppp0`–`ppp1`/`ipsec0`–`ipsec2`
(`utun`-туннели намеренно исключены — блок убил бы прокси; высшие `en*`/`ppp*`/`ipsec*` и UDP не покрыты).

**Важно про обход wrapper'а:** PF защищает **только процесс под UID 503**. Пока назначение этого UID
идёт через сам wrapper (`sudo -u`, follow-up), обход wrapper'а (прямой binary, Go `exec.LookPath` в AO
worktree, чужой wrapper) оставляет codex под 501 — **вне PF**. Так что утверждение «обход wrapper'а
нерелевантен» станет верным **только** когда codex принудительно запускается под 503 независимо от
wrapper (например, launchd-служба, а не wrapper-команда). Значит **прямо сейчас** единственная живая
защита от прямого выхода — wrappers + scoped VSCode env (слой 2; codenv с контракта 2026-10-07 — только residual-чистка gui-домена, прокси не сеет). Полные детали — в разделе «🔒 PF codex-изоляция».

**2. SOCKS5-wrappers — defense-in-depth / best-effort переход.** Прокладки, которые выставляют
codex'у env на SOCKS5, чтобы трафик шёл правильным путём *до того*, как PF его всё равно защитит.
Wrappers **не являются границей изоляции** — у них нет замкнутого инварианта (обходятся PATH/чужим
binary/exec.LookPath), поэтому границей служит именно PF. Wrappers остаются как переходный слой и
оптимизация (направляют трафик по нужному каналу без необходимости полагаться на блок):

- **`~/bin/codex-srouter`** — wrapper CLI: выставляет `HTTP_PROXY/HTTPS_PROXY=socks5h://127.0.0.1:10808`
  перед вызовом реального codex (`socks5h` = DNS резолвится прокси, важно за GFW). Имя `codex-srouter`
  (не `codex`) убирает коллизию неймспейса wrapper↔real-binary (issue #169). В интерактивном zsh
  shell-функция `codex()` зовёт его по абсолютному пути — привычный `codex …` сохранён.
- **`~/bin/codex-app-proxy`** — резервный wrapper App: `open -na Codex.app --args
  --proxy-server=socks5://...` (Chromium flag; env не дублирует). Нужен только как ручной
  workaround, если системный SOCKS почему-то нельзя починить/включить — **обычный запуск из
  Dock работает штатно**: Chromium-оболочка ChatGPT.app/Codex.app читает СИСТЕМНЫЙ macOS SOCKS
  активного network service (`networksetup -getsocksfirewallproxy`), а не launchctl gui-env.
  Если Chromium течёт мимо прокси при живом Dock-запуске, причина почти всегда — выключенный/
  неверный системный SOCKS, а не отсутствие `--proxy-server`: `srouter doctor` покажет её явно
  и подскажет `srouter system-proxy repair` (настраивает и включает SOCKS `127.0.0.1:10808` на
  активном network service, бэкапя чужой выключенный endpoint; отказывает без мутации, если там
  уже настроен чужой ВКЛЮЧЁННЫЙ прокси; мутации транзакции исполняются одной партией —
  один admin-диалог вместо диалога на каждую команду). `srouter system-proxy restore` возвращает бэкап.
- **LaunchAgent `com.srouter.codenv` — residual-чистка gui-домена (контракт 2026-10-07)** —
  ambient env-прокси в launchd gui-домен НЕ сеется (через туннель ходит только явно попросившее:
  xray-правила, git per-host, per-tool wrappers, `curl -x`). Агент (RunAtLoad + StartInterval=300,
  переживает ребут) запускает скрипт `srouter-codex-env.sh`, который каждые 5 минут СНИМАЕТ
  proxy-ключи (scheme+all+NO_PROXY, оба регистра — `CODEX_LAUNCHCTL_UNSET_KEYS`): `launchctl setenv`
  не ретроактивен и не снимает то, чего не ставит — residual старых посевов (#331/#340/#197) иначе
  жил бы в gui-домене вечно. История: до 2026-10-07 агент сеял `socks5h://127.0.0.1:10808` (+privoxy
  плечо #340) для **Rust app-server ChatGPT.app/Codex.app** — снято осознанно (ложные «прямые»
  пробы диагностики, рестарт xray рвал TLS чужого трафика, privoxy-SPOF). **Claude Code не
  конфликтует** (#130 снят): CC CLI читает прокси из `~/.claude/settings.json`, а не из launchd
  gui-env — и с контракта не сеет туда ничего.
- **VSCode `http.proxy` (scoped, #185)** — `http://127.0.0.1:10808` в настройке VSCode/Cursor: HTTP-прокси
  в тот же xray `socks-in` (он смешанный), не privoxy. Socks-схему не пишем (#459): глобальный `fetch`
  VS Code с ней идёт на SOCKS-порт по TLS. Старое `socks5h://…` `srouter install` мигрирует сам.
  **Комплементарен codenv**: расширение `openai.chatgpt` в Code/Cursor — отдельный клиент от ChatGPT.app;
  строит `HTTP_PROXY`/`HTTPS_PROXY` **в env порождаемого codex-процесса**, не трогая Claude Code.
  ⚠️ Install правит **только существующий** `settings.json` редактора и **не создаёт** его сам — если
  VSCode/Cursor отсутствуют на момент install, этот guard не активен (`srouter doctor` покажет);
  повторите `srouter install` после установки редактора.
- **`~/bin` в `~/.zshrc`** — чтобы wrapper был раньше системного codex в PATH.

Всё ставит/убирает `srouter install`/`uninstall` (marker-gate: чужой wrapper/плагин не трогает).
Проверка wrappers: `which codex` → `/opt/homebrew/bin/codex` (real binary); `which codex-srouter` →
`~/bin/codex-srouter`; `codex doctor` → `proxy env vars: HTTP_PROXY, HTTPS_PROXY`.
Состояние PF-codex (записанное состояние установки, **не** живая проверка границы — `status-codex`
читает lease, не зовёт `pfctl` и не проверяет, что codex реально бежит под uid 503):
`python3 isolate_firewall.py status-codex` (см. секцию PF ниже).

> Почему не `[network] proxy_url` в `~/.codex/config.toml`? Ключ валидный, но управляет
> execution-scoped sandbox-прокси для субпроцессов codex, а не HTTP-клиентом к `chatgpt.com`. Для
> клиента работает только env (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`).
> Почему не отдельный WS-proxy env? `WS_PROXY`/`WSS_PROXY` тоже игнорируются (проверено в 0.142.5).
> Профиль `openai-http` с `supports_websockets=false` даёт 401 с ChatGPT-подпиской. Поэтому — SOCKS5
> напрямую, единый рабочий путь. **Гарантию блокировки прямого TCP-выхода codex на en0–en6/ppp0–ppp1/ipsec0–2
> даст PF kill-switch — но только когда codex запущен под uid 503 независимо от wrapper'а (не командой
> wrapper'а `sudo -u`, а, например, launchd-службой), плюс доменная изоляция и TCP на en/ppp/ipsec; пользователь
> uid 503 уже создаётся install, #186.** env/wrapper обходятся PATH; PF сильнее — но лишь для процесса
> под 503. Пока эта активация не завершена (follow-up — независимый запуск под 503),
> единственная живая защита от прямого выхода — wrappers + scoped VSCode env (слой 2; codenv — только residual-чистка, контракт 2026-10-07).

> **Обход wrappers и статус изоляции.** Ранее wrapper был единственным слоем, и его обходы были
> дырами: в AO worktree claude-code (Go) резолвит codex через Go `exec.LookPath`, который
> игнорирует zsh-функции и берёт `/opt/homebrew/bin/codex` (real binary), а wrapper не зовётся.
> PF закроет такой обход **только если** codex запущен под uid 503 **независимо от wrapper'а**
> (например, launchd-службой, а не командой wrapper'а): тогда обход wrapper'а не меняет UID и PF
> дропнет TCP на en0–en6/ppp0–ppp1/ipsec0–2. Но пока назначение uid 503 — через тот же wrapper (`sudo -u`,
> follow-up), обход wrapper'а оставляет codex под 501 = вне PF. То есть обход wrapper'а = дыра и
> **до**, и **после** текущего follow-up, пока запуск под 503 не стал независимым от wrapper.
> Фикс на стороне AO — `ALL_PROXY=socks5h://127.0.0.1:10808` в env воркера. Для AO-воркеров всё же лучше
> держать `ALL_PROXY`, чтобы трафик шёл по нужному каналу сразу.

## Интеграции

| Инструмент | Подключение |
|---|---|
| **Claude Code** | `HTTPS_PROXY=http://127.0.0.1:8118` в `~/.claude/settings.json` (privoxy HTTP; SOCKS5 CC не умеет) |
| **Codex CLI/App** | **напрямую SOCKS5 в xray** (`socks5h://127.0.0.1:10808`) несколькими живыми путями, минуя privoxy: CLI-wrapper (env), СИСТЕМНЫЙ macOS SOCKS активного network service для Chromium-оболочки App (обычный запуск из Dock — `srouter doctor`/`srouter system-proxy repair` чинят выключенный/неверный SOCKS без переустановки), LaunchAgent `com.srouter.codenv` (residual-чистка gui-домена — контракт 2026-10-07: ambient-прокси не сеется; исторически #189/#190 — gui-SOCKS5 env для Rust app-server), scoped VSCode `http.proxy` (расширение `openai.chatgpt`, #185; только если install обновил существующий settings.json); + **PF kill-switch в ядре** (#168) как будущая fail-closed граница (режет прямой TCP-выход codex на en0–en6/ppp0–ppp1/ipsec0–2, разрешая loopback SOCKS5 по TCP; пока дормантен — пользователь uid 503 уже создаётся install (#186), активируется после полной активации: запуск codex под uid 503 **независимо от wrapper'а** (не sudo -u в wrapper) + доменная изоляция + TCP на en/ppp/ipsec, отдельный follow-up). privoxy портит WS-стриминг Codex (`Reconnecting`/`request timed out`); `[network] proxy_url` в `~/.codex/config.toml` мёртв в codex 0.146 (управляет execution-scoped sandbox-прокси для субпроцессов, не клиентом) — поэтому CLI-wrapper `~/bin/codex-srouter` (имя убирает коллизию wrapper↔real-binary #169) + системный SOCKS (App Chromium) + scoped VSCode `http.proxy` (расширение). `~/bin/codex-app-proxy` остаётся резервным ручным workaround'ом, не основным путём запуска App. См. раздел «Изоляция Codex». |
| **git / gh** | scoped git-прокси `http.https://github.com.proxy → socks5h://127.0.0.1:10808` (xray, `git_proxy.py`); gh работает **напрямую** через Go-стек (GFW не режет) → для VPS-независимости: `gh` через `env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy` (оба регистра), `git` через `git -c http.https://github.com.proxy=` (env -u НЕ трогает git-config) — см. раздел «gh / git: прямой доступ» |
| **Браузер** | системный SOCKS5 `127.0.0.1:10808` (вайтлист разруливает сам) |

## Откат

```bash
srouter uninstall      # выбор данных и зависимостей, затем общий план и подтверждение
srouter uninstall -y   # вернуть исходные настройки; сохранить данные и зависимости
srouter uninstall -y --purge --remove-deps  # явно удалить также данные и свои зависимости
```

Сначала выгружаются собственные агенты и останавливаются сервисы, затем возвращаются
исходные файлы, DNS и прежнее состояние сервисов. Удаляются только доказанно свои
маршруты, PF-правила и интеграции. История первой установки сохраняется при reinstall;
файлы восстанавливаются с прежними правами, владельцами, ACL и extended attributes.

`--purge` удаляет данные srouter только после полного успешного отката. `--remove-deps`
удаляет только записанные как установленные srouter формулы; общие и ранее установленные
пакеты сохраняются, Homebrew autoremove отключён. При конфликте или сбое возвращается
ненулевой код, state и бэкапы остаются для повтора. Старую установку без истории нельзя
достоверно вернуть к неизвестным настройкам: они не заменяются выдуманными дефолтами.
`./uninstall.sh apply` использует тот же полный путь. [Приёмка в macOS VM](tests/macos/README.md).

## Ручное переключение активного узла (hybrid-adopt)

На hybrid-adopt машине (`POST /api/node/select/<name>` отвечает `409`: select регенерирует
конфиг с нуля и сносит managed-whitelist, #136/#313) узел переключают **вручную**. Процедура:

1. В живом конфиге `/opt/homebrew/etc/xray/config.json` править два поля outbound `reality-out`:
   `address` и `port` (пример A/B 2026-09-30: `85.136.181.198:443` → `78.47.183.125:8443`).
   Программные мутации берут `local_state._routing_config_lock`; руками — править, когда не идут
   apply/мутации дашборда.
2. В `srouter.local.json` выставить `active_node.name` = целевой узел (он должен быть
   `enabled: true`) — консистентность с #200-гардом (`compare_endpoint_with_xray`):
   `endpoint_host`/`route_ip` узла уже совпадают с новым address.
3. `brew services restart xray` (та же константа, что `node_selector.XRAY_RESTART_CMD`).
4. Verify: `curl -x http://127.0.0.1:8118 https://api.ip.sb/ip` → exit-IP нового узла
   (api.ip.sb не в routing-списке, поэтому через основной socks он идёт direct — проверять
   именно через 8118 с доменами из списка нельзя). Откат симметричен.

Куда переключаться — подсказывает вкладка «Прокси»: бейдж «рекомендация»
(`/api/nodes/ranking` → `node_selector.recommendation`, порог `SWITCH_MARGIN=0.05`) замеряет
все `enabled`-узлы параллельно (ping/loss/throughput через пер-узловые probe-порты). Неактивному
узлу нужен probe-инбаунд в живом конфиге (`probe-<имя>` на порту `probe.socks_port` +
outbound `probe-out-<имя>` + routing-правило по `inboundTag`) — на adopt-машине пару вписывают
руками по образцу `gen_xray_config._probe_inbound`/`_vless_outbound` (без этого узел в
рекомендации не участвует). Автопереключения нет — policy locked: observe → manual →
автоматизация отдельным follow-up.

## gh / git: прямой доступ, не через прокси (#199)

`gh` и `git` к github.com **запускайте с прямым доступом** — это **VPS-независимый** dev-workflow:
github-операции переживают смерть VPS (24/7 resilience). Но `gh` и `git` — **разные стеки прокси**,
им нужны **разные команды** (verify 2026-07-27).

**Эмпирический диагноз (verify, 2026-07-27):** github TCP напрямую открыт (`nc github.com 443`
= OPEN — GFW не режет TCP-слой). Разница стеков решает исход:

| Путь | Результат | Причина |
|---|---|---|
| `gh api user` напрямую (снят env-прокси) | ✅ работает (3/3) | **gh (Go)** — свой HTTP/TLS-стек + resolver, обходит GFW TLS-блокировку |
| `curl https://api.github.com` напрямую | ❌ timeout (5/5) | LibreSSL + системный resolver → GFW-заблокированный IP, TLS режется |
| `gh`/`git` через прокси (`HTTP_PROXY=8118` → VPS) | ❌ timeout когда VPS мёртв | зависит от VPS; выглядело как «флап gh» |

То, что казалось флапом `gh` = смешанные сценарии: то через прокси (наследуется из env caller'а),
то напрямую — в зависимости от `HTTP_PROXY` в окружении.

**Два источника прокси → две команды.** srouter ставит прокси в **двух** местах, и `env -u`
снимает только один из них:

| Стек | Источник прокси | Что снимает | Команда прямого доступа |
|---|---|---|---|
| **gh (Go)** | env (`HTTP_PROXY`/`http_proxy`, оба регистра — Go `httpproxy` fallback) | `env -u` (оба регистра!) | `env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u NO_PROXY -u http_proxy -u https_proxy -u all_proxy -u no_proxy gh ...` |
| **git over https** | git-config `http.https://github.com.proxy` (scoped, `git_proxy.py`) | `git -c` (env -u **НЕ** трогает git-config) | `git -c http.https://github.com.proxy= fetch\|pull\|push` |

```bash
# gh — снять env-прокси ОБА регистра (Go fallback на lowercase http_proxy/https_proxy):
env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u NO_PROXY \
    -u http_proxy -u https_proxy -u all_proxy -u no_proxy gh pr merge 123
env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u NO_PROXY \
    -u http_proxy -u https_proxy -u all_proxy -u no_proxy gh issue create ...

# git over https — env -u НЕ трогает scoped git-config, нужен git -c (пустое значение перекрывает):
git -c http.https://github.com.proxy= fetch
git -c http.https://github.com.proxy= pull

# clone: gh repo clone ДЕЛЕГИРУЕТ внутреннему git → scoped git-config применяется к clone.
# VPS-независимый clone — через git -c (или gh api, или ssh:22):
git -c http.https://github.com.proxy= clone https://github.com/axisrow/srouter.git
git clone git@github.com:axisrow/srouter.git   # ssh:22 открыт напрямую (nc github.com 22 = OPEN)
```

**Связь с srouter:** `srouter install` автоматически ставит scoped git-прокси
`http.https://github.com.proxy → socks5h://127.0.0.1:10808` (xray, `git_proxy.py`, issue #130) —
он направляет `git` к github через ускоритель. `srouter uninstall` его снимает. Это полезно, когда
ускоритель жив, но делает `git` **VPS-зависимым**: `env -u` его **не** снимает (это git-config, не
env), нужен `git -c http.https://github.com.proxy=`. `gh` снимается `env -u` (оба регистра env).
`srouter doctor` показывает этот чек (`gh/git direct`) с подсказкой обеих команд, когда git-proxy
включён — info-only, не роняет вердикт.

**Тумблер `srouter git-proxy` (2026-09-30):** управление всеми слоями git-прокси одной командой —
не руками в каждом репо:

```bash
srouter git-proxy status            # эффективный вердикт по ВСЕМ слоям (local urlmatch > global
                                    # urlmatch > глобальные http.proxy/https.proxy > env)
srouter git-proxy enable [--force]  # включить managed SOCKS5 xray (чужое значение — с --force)
srouter git-proxy disable           # снять managed-ключ
srouter git-proxy disable --full    # + снять бесхозные ГЛОБАЛЬНЫЕ http.proxy/https.proxy
                                    # (чужие значения — только с --full --force)
```

Прецедент 2026-09-30: doctor показывал «github идёт напрямую», пока бесхозный глобальный
`http.proxy = 8118` реально проксировал git, а локальные `proxy = ""` в `.git/config` отдельных
репо молча глушили глобальный ключ. Теперь `status` вычисляет ЭФФЕКТИВНОЕ значение лестницы git
и называет слой-источник; `doctor` (чек `gh/git direct`) использует тот же композер. Смена порта —
в одном месте (`dashboard_common`, #155), затем `enable --force` переписывает ключ.

Оговорка об эмпирике: «github TCP напрямую открыт» — не константа. 2026-09-29/30 в окнах GFW
прямой `github.com` был TCP-чёрной дырой с cellular-hotspot и wifi «103» (20.205.243.166 не
отвечал на SYN), при этом путь через туннель давал 200 за ~0.7 c, а `api.github.com` оставался
прямодоступным. Прямой путь — вероятностный fallback, не гарантия; в GFW-окнах живёт туннель.

## SSH через туннель `srouter ssh` (#438)

Порт 22 наружу закрыт (GFW): SSH напрямую — `Connection refused`, а длинные сессии
(`dokku git:sync --build` и т.п.) через туннель рвутся без правила и без keepalive.
Два слоя, оба ручные (roadmap: observe → manual action):

```bash
srouter ssh route on      # правило xray «port 22 → туннель» (ставится ПЕРВЫМ из семейства:
                          # даже github-direct on не уводит SSH напрямую)
srouter ssh route status  # включено ли правило
srouter ssh route off     # убрать правило
srouter ssh setup         # managed-include ~/.ssh/srouter.conf: ProxyCommand nc -x
                          # 127.0.0.1:10808 -X 5 + ServerAliveInterval 15 / CountMax 4
                          # + Include в КОНЕЦ ~/.ssh/config (backup при первой модификации)
srouter ssh status        # сводка: правило в xray + аудит ~/.ssh/config (ProxyCommand
                          # покрывает все хосты? ServerAlive заданы? кто идёт мимо туннеля?)
```

`Include` в конце: наш `Host *` работает как дефолт (first-obtained-wins) — явные настройки
кастомных секций сохраняются, но секция с `ProxyCommand none`/чужим прокси будет видна в
аудите как `down`. `setup` идемпотентен и не переписывает ваш конфиг целиком.

## Тумблер `srouter go-proxy` (2026-09-30)

`proxy.golang.org` — та же GFW-чёрная дыра, что и github.com в плохие окна (эмпирика
2026-09-30: напрямую TCP-timeout, через туннель 200 за 1.2 с). Транспортного конфига у Go нет
(`go env -w HTTPS_PROXY` отвергается), поэтому два режима:

```bash
srouter go-proxy status                    # слои: wrapper ~/bin/go | GOPROXY | env + вердикт
srouter go-proxy enable                    # mirror (дефолт): GOPROXY=https://goproxy.cn,direct
                                           #   — зеркало в Китае, GFW не трогает, VPS-независимо
srouter go-proxy enable --mode=tunnel      # wrapper ~/bin/go (marker-managed, как codex-wrappers):
                                           #   HTTPS_PROXY=socks5://127.0.0.1:10808 → proxy.golang.org
srouter go-proxy disable [--full]          # снять wrapper; --full — и managed GOPROXY (go env -u)
```

Mirror — дефолт по канону #199: Go-сборки живут при мёртвом туннеле. Чужой `GOPROXY`/чужой
`~/bin/go` без маркера не перезаписываются без `--force` (#307-канон). Реальная проба 2026-09-30:
`go mod download` свежего модуля после `enable` проходит, включая чистый env без прокси.

## Ручная отметка качества интернета `srouter mark`

```bash
srouter mark ok                # «сейчас работает нормально»
srouter mark bad "видео лагает"
```

Субъективный вердикт в момент ощущения + контекст сети (метка/известность) дописываются в
`~/Library/Logs/srouter-net-marks.jsonl` — для последующей сверки с автометриками
(watchdog-тики, netprobe-ноги). `good` — резерв под будущую автоматическую разметку
(глазного критерия «хорошо vs норм» нет), вручную ставятся `ok`/`bad`.

## PF-изоляция доменов (опционально)

**Цель:** пакеты к Proxy-доменам (`api.anthropic.com`, `console.anthropic.com`, `claude.ai`) физически
не могут уйти через реальный интерфейс (en0/ppp0/ipsec0) — даже если Claude Code забудет `HTTPS_PROXY` или
любая программа полезет напрямую. PF режет в ядре macOS. Если прокси упал — трафик в ниду
(fail-closed), НЕ напрямую.

Управление — через карточку «Изоляция доменов (PF)» в дашборде: кнопки **Включить / Выключить / Обновить IP**.
Или через CLI:

```bash
python3 isolate_firewall.py enable       # dig домены → IP → блок в ядре
python3 isolate_firewall.py disable      # снять блок
python3 isolate_firewall.py refresh      # re-dig (IP меняются у CloudFront/Anthropic)
python3 isolate_firewall.py status       # текущее состояние
```

**Как это работает (механика «глаза и руки»):**
- `dig @8.8.8.8 <domain>` (A) и `dig @8.8.8.8 <domain> AAAA` — узнать IP домена **обоих семейств**
  (IPv4 и IPv6). Без v6 изоляция бесполезна: программы предпочитают IPv6 при наличии AAAA, и трафик
  уходит по v6 мимо v4-блока («глаза»: домен → IPv4 + IPv6).
- `pfctl -a com.apple/srouter_isolate -t srouter_proxy_ips -T replace <ips>` — положить оба семейства
  в таблицу файрвола («руки»: охранник PF в ядре + листок с номерами). PF mixed-таблица принимает
  IPv4 и IPv6 вместе. Всё, что идёт на эти IP через en0/ppp0/ipsec0 по портам 80/443 — умирает. Через прокси
  (xray→VPS) — работает: xray шлёт на IP VPS, не на IP Claude.

**Двухфазная загрузка** закрывает стартовое окно (между бутом и `dig`+`pfctl`): при загрузке macOS
сначала блокируются подсети Anthropic (`160.79.104.0/21`) — claude.ai отрезан с первой секунды,
интернет жив; когда srouter собрал конкретные IP — блок сужается до точных адресов.

### 🚨 Если интернет сломался

PF-изоляция режет в ядре — если что-то пошло не так, **вернуть сеть одной командой**:

```bash
sudo pfctl -a "com.apple/srouter_isolate" -F all          # снять доменную изоляцию
sudo pfctl -a "com.apple/srouter_isolate/codex" -F all    # снять codex-изоляцию (sub-anchor)
```

Если не помогло (или anchor не виноват), **полностью выключить PF** (ядерный вариант, возвращает
всю сеть, но отключает и Traffic Guard throttle):

```bash
sudo pfctl -d                                     # выключить PF целиком
```

После восстановления сети — разберитесь, что сломалось (`~/Library/Logs/srouter-dashboard.err.log`),
почините, и включите PF обратно (`sudo pfctl -E`) перед повторной изоляцией.

**Ограничения:** блок по IP (не SNI — SNI потребует TUN/Mihomo, отложено); подсети на старте режут
чуть шире (соседние Anthropic-домены напрямую отрезаны, через прокси работают); IP меняются →
обновление каждые 6 ч (устаревший IP в таблице безвреден — мы блокируем, не разрешаем).

### 🔒 PF codex-изоляция (kill-switch)

codex — отдельная fail-closed граница в том же PF-ядре, но в **sub-anchor**
`com.apple/srouter_isolate/codex` (живёт под доменной изоляцией выше — вычисляется только при её
активной родительской директиве, см. ограничения ниже). После активации правила режут **прямой
TCP-выход codex, запущенного под системным UID 503**, на физических интерфейсах `en0`–`en6`,
`ppp0`–`ppp1`/`ipsec0`–`ipsec2` и разрешают TCP на loopback SOCKS5 `127.0.0.1:10808` (→ xray → VPS); UDP и неучтённые
интерфейсы правилом не покрываются. PF матчит **только** трафик `user 503` — обход wrapper'а (rename
PATH, прямой binary, чужой wrapper), оставляющий codex под 501, **не покрывается**, пока запуск под 503
не станет независимым от wrapper (см. known-limitations).

**Статус:** install **автоматически создаёт** системного пользователя `_srouter_codex` (uid 503,
не-логин: `UserShell=/usr/bin/false`, `NFSHomeDirectory=/var/empty`, dedicated gid 503) и грузит
ruleset в sub-anchor (матч по `user 503`). Это **инфраструктура**, но не активная защита — см.
known-limitations ниже (пока ни одно условие не выполнено, ни один codex-процесс не защищён).
Doctor показывает состояние через чек `codex-isolation (PF kill-switch)`.

**Known-limitations (почему пока standby, не полная kill-switch):**

1. **Codex ещё бежит под пользовательским UID (501), не под 503** — PF-правила загружены, но
   простаивают (матчат только трафик UID 503, которого пока ни один процесс не генерирует). Интеграция
   `sudo -u _srouter_codex` в wrapper — отдельный follow-up.
2. **Codex.app (GUI/Cocoa)** не покрывается (изоляция под не-логин UID проблематична для Cocoa-app,
   дизайн #167 §7 R1) — только codex CLI.
3. **Включённая доменная PF-изоляция выше.** Sub-anchor вычисляется только при наличии родительской
   директивы `anchor "codex"`, которая живёт в strict/working-ruleset доменной изоляции. macOS
   wildcard-anchors не спускаются рекурсивно — без доменной изоляции sub-anchor **не вычисляется
   вовсе**, даже если ruleset загружен (см. комментарий в `isolate_firewall.py`).
4. **Трафик по TCP через `en0`–`en6`/`ppp0`–`ppp1`/`ipsec0`–`ipsec2`.** Это **не замкнутый инвариант на все интерфейсы**:
   `utun`-туннели намеренно исключены (блок убил бы сам прокси), а высшие `en*`/`ppp*`/`ipsec*` и **любой UDP**
   правилом не покрыты. Реальная площадь блокировки — TCP-выход на перечисленных физических
   интерфейсах.

Пока эти ограничения не закрыты — единственная живая защита от прямого выхода codex остаётся
SOCKS5-wrappers + scoped VSCode env (слой 2 выше). Снять вручную: `sudo pfctl -a "com.apple/srouter_isolate/codex" -F all`
(правила PF) и/или `/usr/sbin/sysadminctl interactive -deleteUser _srouter_codex` (системный пользователь, если uninstall
не удалил).


---

# srouter — smart router (English)

> **Smart access acceleration.** srouter **finds faster routes** instead of the standard ones
> whenever the latter show increased latency or instability. This is **adaptive routing**: requests
> to resources with reduced access speed are sent over an optimized path through an overseas relay
> node, while all other traffic goes directly.

## What it is

A toolkit for **adaptive traffic routing** that bypasses throttling by always choosing the best
path and continuously optimizing it. Two parts:

1. **Server side — Docker accelerator nodes.** Deploy on a VPS outside the restricted region. Run
   **multiple** nodes and connect them all — srouter ranks them by speed and recommends the fastest
   (switching is manual).
2. **Local side — client installer.** Routing client, fast DNS, and a monitoring/control dashboard
   (macOS).

## Adaptivity: three levels

| Level | Chosen / optimized | How |
|---|---|---|
| **Accelerator node** | ranked by speed, fastest recommended | continuous latency + throughput probing; manual switch |
| **Route** | optimal path per resource | auto‑detected hot (popular) routes, cached & prioritized |
| **Physical link** | working interface | Wi‑Fi → mobile (USB / hotspot) on failure |

## Self‑optimization (what it does on its own)

Metric collection, route caching and node ranking are automatic; changing the active node is manual,
on the dashboard's recommendation.

- **Auto‑detects popular routes** and keeps a pre‑selected optimal path for them — cutting
  path‑selection time.
- **Optimizes path‑selection speed** via a hot‑route cache (decisions from a precomputed table).
- **Scores by throughput** — nodes ranked by latency *and* real bandwidth; the dashboard
  **recommends** the best combination (switching is manual).
- **Health‑checks & best‑node recommendation** — a degraded node (latency/throughput/loss) makes
  the dashboard rank nodes and **recommend** the best; switching the active node is manual (a button).
  v1 has no auto‑failover — node changes stay deliberate. *(Auto‑failover is on the roadmap.)*

## Components

- **Accelerator nodes (Docker):** Xray **VLESS + Reality** on :443, masqueraded as a real TLS site.
  Scalable via `docker compose up`.
- **Routing client:** `app → privoxy (HTTP) → xray (SOCKS5) → selected active node`, with **whitelist routing**.
- **Fast DNS:** local `dnsmasq` with `all-servers` (parallel queries, first answer wins).
- **Dashboard** (`dashboard.py`): connection‑flow, geo/IP/latency/throughput monitoring, DNS health,
  interfaces, node selection. Simple/Cinematic modes, i18n EN/RU/ZH.
- **Link failover:** Wi‑Fi → mobile (USB / hotspot) by priority on connectivity loss. *(Bluetooth/PAN
  is on the roadmap; channels today are Wi‑Fi and USB only.)*

## Install (local, macOS)

> Requires Homebrew. Some steps (DNS on :53, routes) need an administrator password.
> Two paths: **sudo** (one password, then zero dialogs) or **osascript** (GUI prompt on each
> privileged action). Choose what fits your setup.

```bash
# 1. Install the srouter command (into the active python3 — it holds flask as a dependency):
python3 -m pip install --upgrade pip          # needs pip >= 21.3 for PEP 660 editable install
pip install -e .

# 2. Create the local config from the template and fill in your addresses (otherwise the
#    dashboard exits with a friendly error — srouter_config.py is not in the repo):
cp srouter_config.example.py srouter_config.py
#    → open srouter_config.py and fill GATEWAY / VPN_SERVER / VPN_EXIT_IP.

# 3. Install the full stack with one command:
#    Scenario A — sudo (one password entry, then zero osascript dialogs; for servers/dev):
sudo srouter install --python $(which python3) -y
#    Scenario B — osascript (GUI dialog on each privileged action; for user mac):
srouter install
#   • installs brew services xray/privoxy/dnsmasq and writes their configs;
#   • sets DNS, installs the dashboard LaunchAgent and watchdog;
#   • sets up ppp-hook for instant split-route on VPN up;
#   • configures proxy for Claude Code and git (github.com);
#   • isolates Codex via three live paths plus a future fail-closed boundary: SOCKS5 wrappers
#     (~/bin/codex-srouter + codex-app-proxy, zsh function — CLI / App Chromium shell), the
#     com.srouter.codenv LaunchAgent (historically #189/#190 — gui-SOCKS5 env; since the
#     2026-10-07 contract it ONLY purges residual proxy keys from the gui-domain — ambient
#     env-proxy is seeded in no layer), and scoped VSCode http.proxy (#185 — the openai.chatgpt extension; only if install
#     updated an existing editor settings.json) — all three bypass privoxy, routing Codex straight to
#     xray; + a PF kill-switch in the kernel (#168) as the future fail-closed boundary (cuts codex
#     direct TCP egress on en0–en6/ppp0–ppp1/ipsec0–2, allowing TCP to loopback SOCKS5); install creates the
#     uid 503 user (#186), but the rules stay dormant — they activate after full activation (launching
#     codex under uid 503 INDEPENDENTLY of the wrapper, not via wrapper sudo -u — e.g. a launchd
#     service; + domain isolation + TCP on en/ppp/ipsec, a separate follow-up);
#   • prints a plan and asks for confirmation.
srouter status         # check the daemon is up (http://127.0.0.1:8787)
srouter doctor         # diagnostics: ports + tunnel + Claude-proxy (✅/❌)
srouter sync           # import endpoint from the live xray into local.json (placeholder drift, #200)

# Dashboard daemon control (the stack is untouched):
srouter start          # start the daemon (if the LaunchAgent is already installed)
srouter stop           # stop the daemon (the plist is kept)
srouter restart        # restart the daemon (apply code changes)

# Protect Privoxy from unprivileged agent lifecycle commands (#122):
srouter privoxy protect --strict  # one-time system-domain migration; asks for authorization
srouter privoxy status            # read-only, no password
srouter privoxy restart           # requires password/Touch ID every time
srouter privoxy unprotect         # privileged rollback to the previous user service

# Privoxy log observability (#152): by default protected Privoxy is SILENT (privacy — nothing is
# written to disk), logfile is empty. To catch flap/timeouts to github over 8118, enable connection
# logging (private: no URL/body) at FIRST protection:
SROUTER_PRIVOXY_DEBUG=2 srouter privoxy protect --strict   # debug 2 = connections in config
# Levels (privoxy user-manual, bitmask): 2=connections (recommended),
# 1=URLs (⚠ sensitive: tokens/query are written to disk — opt-in only).
# 8 (header parsing) and 32768 (raw) are NOT exposed via env — they write headers/body to disk.
# CHANGING the level on an ALREADY protected privoxy: protect --strict sees a healthy service and
# leaves the config untouched. To change debug, roll back first: `srouter privoxy unprotect`, then
# protect with a new SROUTER_PRIVOXY_DEBUG (transactional reconfigure without unprotect is a follow-up).
# `srouter doctor` shows: is debug on? empty logfile while on → WARN.

# Tunnel quality trend (observe-only): the watchdog already curls the tunnel every ~20s;
# it records that same request's timing split (connect / path+TLS / server response /
# total) to ~/Library/Logs/srouter-watchdog.metrics.jsonl once a minute — ZERO extra network
# traffic. The dashboard "Tunnel quality (trend)" panel compares the 15-min median against a
# "same hour, past days" baseline and shows degradation without acting on it (automation
# ladder: observe first). Config (srouter.local.json -> probes): metrics_enabled (default
# true), metrics_interval_sec (60), metrics_retention_days (7).
# The passive 5xx-rate row needs the privoxy access log (debug 1, see the note above);
# without it the row just shows "disabled".

# Passively record future attempts to mutate Privoxy (#122):
srouter privoxy audit install     # asks for authorization; /usr/bin/eslogger needs Full Disk Access
srouter privoxy audit status      # read-only auditor state
srouter privoxy audit report      # recent matching commands, read-only
srouter privoxy audit uninstall   # removes daemon but preserves evidence log
```

`srouter install` / `uninstall` manage the **entire stack** (brew services, configs, DNS, LaunchAgent,
watchdog, ppp-hook, Claude Code/git proxy). `start`/`stop`/`restart` — only the dashboard daemon.
`doctor` — one-shot health diagnostics. Watchdog (auto-loaded) — notification on tunnel drop.
Non-interactive path for CI/scripts — `./install.sh apply` (see `install_lib.py`).

Install asks nothing but y/N (#416): foreign or leftover component configs resolve through the
default path — backup `.srouter-backup-<ts>` → regeneration by the generator → restart, with a
one-line report of what was overwritten and where the backup lives. Explicit choices
(`--xray|--privoxy|--dnsmasq adopt|overwrite|skip`) are flag-only, for scripts and edge cases; a
`non_brew_binary` conflict (foreign binary nearby) blocks install unless flagged. Uninstall manages
everything marked with the on-disk srouter marker even when state was lost (the marker is the proof
of ownership, state is an accelerator); truly foreign markerless configs stay untouched, and the
fail-closed arbitrations (ambiguous backups, dead backup pointers) are preserved.

`privoxy protect --strict` moves only Privoxy to a root-controlled LaunchDaemon while the proxy
itself runs as the unprivileged `nobody` user. Its plist/config are not writable by normal processes.
The Privoxy executable and required libraries are copied out of user-owned Homebrew into a root-owned
directory, so a later Homebrew change cannot replace the running service. Strict mode installs
`sudo timestamp_timeout=0`, so every sudo command on this Mac requires fresh authorization. The
dashboard cannot mutate protected Privoxy, and later `srouter install` runs keep the protected service
instead of creating a competing user service.

`privoxy audit` never changes or automatically repairs Privoxy. Its system daemon consumes process
execution events, persists only commands related to the Privoxy lifecycle, and discards everything
else in memory. macOS requires `/usr/bin/eslogger` to be added manually under System Settings →
Privacy & Security → Full Disk Access; `audit status` reports a denial explicitly. Because eslogger's
JSON schema is not stable, parse failures are surfaced as degraded status. Uninstall preserves
`/Library/Logs/srouter/privoxy-audit/command-audit.jsonl` unless `audit uninstall --purge-log` is explicit.

## VPN and split-route

Traffic to the Reality VPS node always goes via the physical interface (en0), **not via VPN** — even
when VPN (ppp0) captures the default route. Instantly: the `/etc/ppp/ip-up` hook fires the moment VPN
goes up and adds the split-route (as root, no osascript). The dashboard shows the route status
(connection-flow card, split_active). For utun-based VPNs — `srouter doctor` will guide you.

## Health and protection from "stuck without AI"

| Tool | What it does |
|---|---|
| **`srouter doctor`** | One-shot diagnostics: ports, tunnel, and an active real-Claude-Code transport test with isolated settings. A dummy API key prevents model calls; the expected API 401 proves proxy transport. |
| **runtime model-override** | Claude Code never verifies model authenticity — only API compatibility. Via the standard `ANTHROPIC_BASE_URL` (+ `ANTHROPIC_DEFAULT_*_MODEL`) a third-party server **silently substitutes the model**, and the client cannot prove it. `srouter doctor` reads the env of the **live** CC process (`ps eww`, same UID) and warns on a non-standard endpoint, `ANTHROPIC_DEFAULT_*_MODEL` slot substitution, and **stale-process** — when settings have been reset to standard but the running CC still holds the override (#143). The only signal of substitution is the `message.model` field in the response; the status-bar client model name does not reflect it. |
| **`GET /health`** | Lightweight HTTP endpoint (`http://127.0.0.1:8787/health`). 200=ok, 503=degraded/down. Never launches Claude Code. |
| **watchdog** (auto) | launchd job (every 20s): passive checks and tunnel ping without launching Claude Code. On drop — **macOS notification** + sound; recovery is quiet. |
| **PF isolation** | fail-closed: proxy down → traffic to nowhere, not direct. See below. |

### Degradation pushes and segment attribution

Watchdog pushes degradation events, and each push answers two questions: **what** happened and
**why** (which network segment is to blame).

Events (sound): `Упало: …` (Basso) — everything is dead; `Деградация N/M: …` (Ping) — driver
checks failed (ports/tunnel/routes), not a speed metric; `Восстановлено` and `Деградация прошла
(было: …)` (Glass) — back to ok, the latter only if the degradation was actually pushed
(anti-oscillation symmetry, #315). Frequency is held by a 900s cooldown + 2-probe hysteresis +
tunnel flap gate (50% failures per 15m).

Push format — sized for the macOS banner (~90 visible chars, inverted pyramid; push texts are
in Russian): `Деградация 1/9: туннель — connection-failed, rc=28 SSL connection timeout, 6/12
фейлов/15м; транзит до VPS (RTT ×3.1)`. The N/M counter sits in the label (M = driver checks);
on set change — `+VPS, −codex; деградируют: …`; the tail carries the tech specs (kind, rc, err,
window) of the first failing driver plus the segment attribution. Check names drop their
parenthetical descriptions (full names live in `srouter netprobe report` and status.jsonl).

Attribution (`diagnose_degradation` in `diag_netprobe.py`) reuses two existing sources, no new
probes: per-phase curl timings through the tunnel (`metrics_store.summarize`: each phase's ratio
vs the circadian same-hour baseline over 1–7 days) and netprobe ICMP legs (gateway/domestic/vps,
every 60s). Rules in order: gateway RTT up → **Wi-Fi/router**; domestic → **ISP**; VPS loss + TLS
phase up → **transit to VPS**; legs clean but TTFB up → **the VPS itself**; TLS up with flat
connect → **DPI/path loss**. Thresholds: ratio ≥ 1.5, loss ≥ 10% or ≥ 2× baseline. Not enough
data → no note (fail-open). Full breakdown — `srouter netprobe report`; forensics —
`~/Library/Logs/srouter-watchdog.status.jsonl` (`segment` field). Env knobs:
`SROUTER_WATCHDOG_DEGRADED_{COOLDOWN,CONFIRM}`, `SROUTER_WATCHDOG_TUNNEL_FAIL_RATE`.

## ChatGPT.app from the Dock and durable chats (#468)

On a Dock launch Chromium relies on the effective macOS SOCKS setting. Check it
separately when using a VPN (#470). In ChatGPT.app 26.1209.22210, NodeService
handles the `durable` WebSocket. If it connects directly while loading history,
zsh users can opt in with `srouter wrappers chatgpt-env install`.

The command backs up an existing `~/.zshrc` to `~/.zshrc.srouter-backup-*` and adds
one block. It requires `CODEX_SHELL=1`, the exact environment query and the direct
parent executable `/Applications/ChatGPT.app/Contents/MacOS/ChatGPT`. Only this query
gets `NODE_USE_ENV_PROXY=1` and HTTP(S) proxy `http://127.0.0.1:10808` with loopback
excluded. App children can inherit these variables. Dock, launchd, AO, Claude and
CLI settings stay unchanged.

Quit with ⌘Q, open the original app from the Dock and verify history and reconnection.
`srouter wrappers chatgpt-env status` checks the block only. App updates can change
the query. To roll back, run `srouter wrappers chatgpt-env uninstall` and relaunch.
Manually edited blocks require inspection.

## Codex isolation: PF kill-switch + SOCKS5 wrappers

Codex (CLI and App) is unstable through privoxy (8118, HTTP-CONNECT) — it corrupts WebSocket
streaming → `Reconnecting 1..5/5` → `request timed out` in interactive mode. Codex supports SOCKS5
natively, so Codex must go **straight to xray (10808)**, bypassing privoxy (Claude Code stays on
privoxy — it can't do SOCKS5). This is implemented in **two layers** — a real boundary and a
best-effort transition:

**1. PF kill-switch — the future fail-closed boundary (primary mechanism, #168).** Kernel PF rules cut
**direct TCP egress of codex running under system UID 503** on the physical interfaces `en0`–`en6`,
`ppp0`–`ppp1`/`ipsec0`–`ipsec2` and allow TCP to loopback SOCKS5 `127.0.0.1:10808` (→ xray → VPS); UDP and unlisted
interfaces are not covered. This is a stronger boundary than wrappers, **but not absolute** (see below).
⚠️ **Right now this is a dormant foundation, NOT an active guard.** Install already creates the user
`_srouter_codex` uid 503 (#186), but real blocking still needs: (a) launching codex under that UID
(`sudo -u _srouter_codex` in the wrapper — a separate follow-up; codex still runs under 501 so the PF
rule does **not** see it — the rule matches only `user 503`), (b) domain PF isolation enabled (without
its parent directive `anchor "codex"` the sub-anchor is never evaluated), (c) traffic over TCP on
`en0`–`en6`/`ppp0`–`ppp1`/`ipsec0`–`ipsec2` (`utun` tunnels are intentionally excluded — a block would kill the proxy;
higher `en*`/`ppp*`/`ipsec*` and UDP are not covered).

**Important about wrapper bypass:** PF protects **only a process running under UID 503**. While that
UID is assigned by the wrapper itself (`sudo -u`, follow-up), a wrapper bypass (direct binary, Go
`exec.LookPath` in an AO worktree, foreign wrapper) leaves codex under 501 — **outside PF**. So the
claim "a wrapper bypass is irrelevant" becomes true **only** once codex is launched under 503
independently of the wrapper (e.g. a launchd service, not a wrapper command). So **today** the single
live guard against direct egress is the wrappers + scoped VSCode env (layer 2; codenv only purges residuals since the 2026-10-07 contract, it seeds no proxy). Full details in the "🔒 PF codex
isolation" section below.

**2. SOCKS5 wrappers — defense-in-depth / best-effort transition.** Shims that set Codex's env to
SOCKS5 so traffic takes the correct path *before* PF guards it anyway. Wrappers **are not the
isolation boundary** — they have no closed invariant (bypassed via PATH / foreign binary /
exec.LookPath), which is why PF is the real boundary. Wrappers remain as a transition layer and an
optimization (they route traffic through the right channel without relying on the block):

- **`~/bin/codex-srouter`** — CLI wrapper: sets `HTTP_PROXY/HTTPS_PROXY=socks5h://127.0.0.1:10808` before
  calling the real codex (`socks5h` = DNS resolved by the proxy, matters behind GFW). The name
  `codex-srouter` (not `codex`) removes the wrapper↔real-binary namespace collision (issue #169). In
  interactive zsh a shell function `codex()` calls it by absolute path — the familiar `codex …` stays.
- **`~/bin/codex-app-proxy`** — fallback App wrapper: `open -na Codex.app --args
  --proxy-server=socks5://...` (Chromium flag; no env duplication). Only needed as a manual
  workaround if the system SOCKS can't be fixed/enabled for some reason — **launching from the
  Dock icon works normally**: ChatGPT.app/Codex.app's Chromium shell reads the SYSTEM macOS SOCKS
  proxy of the active network service (`networksetup -getsocksfirewallproxy`), not launchd
  gui-env. If Chromium leaks direct traffic on a normal Dock launch, the cause is almost always a
  disabled/wrong system SOCKS endpoint, not a missing `--proxy-server`: `srouter doctor` names it
  and points at `srouter system-proxy repair` (sets and enables SOCKS `127.0.0.1:10808` on the
  active network service, backing up a disabled foreign endpoint; refuses without mutating if an
  ENABLED foreign proxy is already there). `srouter system-proxy restore` reverts the backup.
- **LaunchAgent `com.srouter.codenv` — gui-domain residual cleanup (2026-10-07 contract)** —
  ambient env-proxy is NOT seeded into the launchd gui-domain (only explicitly opted-in traffic
  goes through the tunnel: xray rules, git per-host, per-tool wrappers, `curl -x`). The agent
  (RunAtLoad + StartInterval=300, survives reboot) runs `srouter-codex-env.sh`, which every 5
  minutes UNSETS the proxy keys (scheme+all+NO_PROXY, both cases — `CODEX_LAUNCHCTL_UNSET_KEYS`):
  `launchctl setenv` is not retroactive and does not remove what it did not set — residue of old
  seedings (#331/#340/#197) would otherwise live in the gui-domain forever. History: before
  2026-10-07 the agent seeded `socks5h://127.0.0.1:10808` (plus the privoxy shoulder, #340) for
  the **Rust app-server of ChatGPT.app/Codex.app** — deliberately retired (false "direct" probes
  in diagnostics, xray restarts tearing TLS of unrelated traffic, privoxy SPOF). **Claude Code
  does not conflict** (#130 resolved): the CC CLI reads its proxy from `~/.claude/settings.json`,
  not launchd gui-env — and seeds nothing there since the contract.
- **VSCode `http.proxy` (scoped, #185)** — `http://127.0.0.1:10808` in the VSCode/Cursor setting: an HTTP
  proxy into the same xray `socks-in` (it is mixed), not privoxy. No socks scheme (#459): VS Code's global
  `fetch` would speak TLS to the SOCKS port. `srouter install` migrates an old `socks5h://…` value itself.
  **Complementary to codenv**: the `openai.chatgpt` extension in Code/Cursor is a separate client from
  ChatGPT.app; it builds `HTTP_PROXY`/`HTTPS_PROXY` **in the env of the spawned codex process**, leaving
  Claude Code untouched. ⚠️ Install only edits an **existing** editor `settings.json` and **does not
  create** one itself — if VSCode/Cursor is absent at install time, this guard is not active
  (`srouter doctor` will show this); re-run `srouter install` after installing the editor.
- **`~/bin` in `~/.zshrc`** — so the wrapper precedes the system codex in PATH.

All installed/removed by `srouter install`/`uninstall` (marker-gate: a foreign wrapper/plugin is left
untouched). Verify wrappers: `which codex` → `/opt/homebrew/bin/codex` (real binary);
`which codex-srouter` → `~/bin/codex-srouter`; `codex doctor` → `proxy env vars: HTTP_PROXY, HTTPS_PROXY`.
PF-codex state (the recorded install state, **not** a live boundary check — `status-codex` reads the
lease, does not call `pfctl`, and does not verify codex actually runs under uid 503):
`python3 isolate_firewall.py status-codex` (see the PF section below).

> Why not `[network] proxy_url` in `~/.codex/config.toml`? It is a valid key, but it controls the
> execution-scoped sandbox proxy for spawned `codex` subprocesses — not the HTTP client to
> `chatgpt.com`. For that client, only env works (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`).
> Why not a separate WS-proxy env? `WS_PROXY`/`WSS_PROXY` are also ignored (verified in 0.142.5).
> The `openai-http` profile with `supports_websockets=false` 401s on a ChatGPT subscription. So —
> SOCKS5 directly, the one working path. **The guarantee of blocking codex direct TCP egress on
> en0–en6/ppp0–ppp1/ipsec0–2 will come from the PF kill-switch — but only once codex is launched under uid 503
> independently of the wrapper (not via the wrapper's own `sudo -u` — e.g. a launchd service), plus
> domain isolation and TCP on en/ppp/ipsec; the uid 503 user is already created by install, #186.** env/wrappers
> are bypassable via PATH; PF is stronger — but only for a process under 503. Until that activation lands
> (follow-up — independent launch under 503), the only live guard against direct egress is the
> wrappers + scoped VSCode env (layer 2; codenv only purges residuals — 2026-10-07 contract).

> **Wrapper bypass and the isolation status.** Previously the wrapper was the only layer, so its
> bypasses were holes: in an AO worktree, claude-code (Go) resolves `codex` via Go `exec.LookPath`,
> which ignores zsh functions and picks `/opt/homebrew/bin/codex` (the real binary), so the wrapper is
> never called. PF closes such a bypass **only if** codex is running under uid 503 **independently of
> the wrapper** (e.g. a launchd service, not a wrapper command): then bypassing the wrapper doesn't
> change the UID and PF drops the TCP on en0–en6/ppp0–ppp1/ipsec0–2. But while the uid 503 assignment goes
> through the same wrapper (`sudo -u`, follow-up), a wrapper bypass leaves codex under 501 = outside PF.
> So a wrapper bypass is a hole **both before and after** the current follow-up, until launching under
> 503 becomes wrapper-independent. The fix is on the AO side — `ALL_PROXY=socks5h://127.0.0.1:10808` in
> the worker env. AO workers should still
> the fix is on the AO side (`ALL_PROXY=socks5h://127.0.0.1:10808` in the worker env). AO workers
> should still keep `ALL_PROXY` so traffic takes the right channel immediately.

## Rollback

```bash
srouter uninstall      # choose data/dependencies, review the plan, then confirm
srouter uninstall -y   # restore original settings; retain data and dependencies
srouter uninstall -y --purge --remove-deps  # explicitly remove data and owned dependencies
```

Own agents and services stop before files and settings change. Original DNS, files,
service state, permissions, owners, ACLs and extended attributes are restored from
the first installation's history, which survives reinstall. Only owned routes, PF
rules and integrations are removed.

`--purge` deletes srouter data only after a successful rollback. `--remove-deps`
removes recorded owned formulae while preserving preexisting/shared packages and
disabling Homebrew autoremove. Conflicts or failures return a nonzero status and
retain state/backups for retry. Legacy installations without history cannot recover
unknown originals; uninstall does not invent defaults. `./uninstall.sh apply` uses
the same full flow. [macOS VM acceptance procedure](tests/macos/README.md).

## Manual active-node switching (hybrid-adopt)

On a hybrid-adopt machine (`POST /api/node/select/<name>` answers `409`: select regenerates the
config from scratch and destroys the managed whitelist, #136/#313) nodes are switched **manually**:

1. In the live `/opt/homebrew/etc/xray/config.json`, edit two fields of the `reality-out`
   outbound: `address` and `port` (A/B example 2026-09-30: `85.136.181.198:443` →
   `78.47.183.125:8443`). Programmatic mutations hold `local_state._routing_config_lock`;
   by hand — edit while no dashboard apply/mutations are running.
2. In `srouter.local.json`, set `active_node.name` to the target node (must be `enabled: true`)
   — keeps the #200 endpoint-sync guard (`compare_endpoint_with_xray`) green: the node's
   `endpoint_host`/`route_ip` already match the new address.
3. `brew services restart xray` (same constant as `node_selector.XRAY_RESTART_CMD`).
4. Verify: `curl -x http://127.0.0.1:8118 https://api.ip.sb/ip` → the new node's exit IP
   (api.ip.sb is not in the routing list, so via the main socks it goes direct — verify through
   8118 specifically). Rollback is symmetric.

Where to switch: the "Proxy" tab badge «рекомендация» (`/api/nodes/ranking` →
`node_selector.recommendation`, `SWITCH_MARGIN=0.05`) probes all `enabled` nodes in parallel
(ping/loss/throughput via per-node probe ports). A non-active node needs a probe inbound in the
live config (`probe-<name>` on `probe.socks_port` + outbound `probe-out-<name>` + an
`inboundTag` routing rule) — on adopt machines the pair is hand-written following
`gen_xray_config._probe_inbound`/`_vless_outbound` (without it the node is invisible to the
recommendation). No auto-switching — policy locked: observe → manual → automation in a separate
follow-up.

## gh / git: direct access, not via proxy (#199)

Run `gh` and `git` against github.com **with direct access** — this is a **VPS-independent**
dev-workflow: github operations survive a dead VPS (24/7 resilience). But `gh` and `git` are
**different proxy stacks** and need **different commands** (verify 2026-07-27).

**Empirical diagnosis (verify, 2026-07-27):** github TCP is directly reachable (`nc github.com 443`
= OPEN — the GFW does not cut the TCP layer). The stack decides the outcome:

| Path | Result | Reason |
|---|---|---|
| `gh api user` direct (env proxy unset) | ✅ works (3/3) | **gh (Go)** — its own HTTP/TLS stack + resolver, bypasses GFW TLS blocking |
| `curl https://api.github.com` direct | ❌ timeout (5/5) | LibreSSL + system resolver → GFW-blocked IP, TLS cut |
| `gh`/`git` via proxy (`HTTP_PROXY=8118` → VPS) | ❌ timeout when VPS is dead | depends on VPS; looked like "gh flapping" |

What looked like `gh` flapping = mixed scenarios: sometimes via proxy (inherited from the caller's
env), sometimes direct — depending on `HTTP_PROXY` in the environment.

**Two proxy sources → two commands.** srouter installs the proxy in **two** places, and `env -u`
clears only one of them:

| Stack | Proxy source | What clears it | Direct-access command |
|---|---|---|---|
| **gh (Go)** | env (`HTTP_PROXY`/`http_proxy`, both cases — Go `httpproxy` fallback) | `env -u` (both cases!) | `env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u NO_PROXY -u http_proxy -u https_proxy -u all_proxy -u no_proxy gh ...` |
| **git over https** | git-config `http.https://github.com.proxy` (scoped, `git_proxy.py`) | `git -c` (env -u does **NOT** touch git-config) | `git -c http.https://github.com.proxy= fetch\|pull\|push` |

```bash
# gh — unset env proxy BOTH cases (Go falls back to lowercase http_proxy/https_proxy):
env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u NO_PROXY \
    -u http_proxy -u https_proxy -u all_proxy -u no_proxy gh pr merge 123
env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u NO_PROXY \
    -u http_proxy -u https_proxy -u all_proxy -u no_proxy gh issue create ...

# git over https — env -u does NOT touch scoped git-config, use git -c (empty value overrides):
git -c http.https://github.com.proxy= fetch
git -c http.https://github.com.proxy= pull

# clone: gh repo clone DELEGATES to the internal git → scoped git-config applies to the clone.
# VPS-independent clone — via git -c (or gh api, or ssh:22):
git -c http.https://github.com.proxy= clone https://github.com/axisrow/srouter.git
git clone git@github.com:axisrow/srouter.git   # ssh:22 is open directly (nc github.com 22 = OPEN)
```

**Relation to srouter:** `srouter install` automatically sets a scoped git proxy
`http.https://github.com.proxy → socks5h://127.0.0.1:10808` (xray, `git_proxy.py`, issue #130) —
it routes `git` to github through the accelerator. `srouter uninstall` removes it. That's useful
when the accelerator is alive, but it makes `git` **VPS-dependent**: `env -u` does **not** clear it
(it's git-config, not env) — use `git -c http.https://github.com.proxy=`. `gh` is cleared with
`env -u` (both env cases). `srouter doctor` surfaces this check (`gh/git direct`) with both commands
as a hint when the git proxy is enabled — info-only, it does not lower the verdict.

**The `srouter git-proxy` toggle (2026-09-30):** manage all git-proxy layers with one command
instead of per-repo hand edits:

```bash
srouter git-proxy status            # effective verdict across ALL layers (local urlmatch >
                                    # global urlmatch > global http.proxy/https.proxy > env)
srouter git-proxy enable [--force]  # enable managed SOCKS5 xray (foreign value needs --force)
srouter git-proxy disable           # remove the managed key
srouter git-proxy disable --full    # + remove stray GLOBAL http.proxy/https.proxy
                                    # (foreign values only with --full --force)
```

Case study 2026-09-30: doctor reported "github goes direct" while a stray global
`http.proxy = 8118` was actually proxying git, and per-repo `proxy = ""` overrides in
`.git/config` silently muted the global key. `status` now computes the EFFECTIVE value of git's
precedence ladder and names the source layer; `doctor` (the `gh/git direct` check) uses the same
composer. Port changes happen in one place (`dashboard_common`, #155), then `enable --force`
rewrites the key.

Empirical caveat: "github TCP is directly reachable" is not a constant. On 2026-09-29/30, during
GFW windows, direct `github.com` was a TCP black hole from a cellular hotspot and the "103" wifi
(20.205.243.166 dropped SYN), while the tunnel path returned 200 in ~0.7 s and `api.github.com`
stayed directly reachable. Treat the direct path as a probabilistic fallback, not a guarantee;
during GFW windows the tunnel is what works.

## SSH through the tunnel `srouter ssh` (#438)

Outbound port 22 is closed (GFW): direct SSH gets `Connection refused`, and long sessions
(`dokku git:sync --build` etc.) break through the tunnel without a routing rule and keepalive.
Two layers, both manual (roadmap: observe → manual action):

```bash
srouter ssh route on      # xray rule "port 22 → tunnel" (inserted FIRST in the rule family:
                          # even github-direct on cannot send SSH direct)
srouter ssh route status  # is the rule on
srouter ssh route off     # remove the rule
srouter ssh setup         # managed include ~/.ssh/srouter.conf: ProxyCommand nc -x
                          # 127.0.0.1:10808 -X 5 + ServerAliveInterval 15 / CountMax 4
                          # + Include at the END of ~/.ssh/config (backup on first change)
srouter ssh status        # summary: xray rule + ~/.ssh/config audit (does ProxyCommand
                          # cover all hosts? ServerAlive set? who bypasses the tunnel?)
```

`Include` at the end: our `Host *` acts as the default (first-obtained-wins) — explicit
custom-section settings are preserved, but a section with `ProxyCommand none`/a foreign
proxy shows up in the audit as `down`. `setup` is idempotent and never rewrites your
config wholesale.

## The `srouter go-proxy` toggle (2026-09-30)

`proxy.golang.org` is the same kind of GFW black hole github.com is in bad windows (2026-09-30:
direct TCP timeout, 200 in 1.2 s through the tunnel). Go has no transport-proxy config
(`go env -w HTTPS_PROXY` is rejected), hence two modes:

```bash
srouter go-proxy status                    # layers: ~/bin/go wrapper | GOPROXY | env + verdict
srouter go-proxy enable                    # mirror (default): GOPROXY=https://goproxy.cn,direct
                                           #   — China mirror, GFW-immune, VPS-independent
srouter go-proxy enable --mode=tunnel      # ~/bin/go wrapper (marker-managed, like codex wrappers):
                                           #   HTTPS_PROXY=socks5://127.0.0.1:10808 → proxy.golang.org
srouter go-proxy disable [--full]          # remove the wrapper; --full also resets managed GOPROXY
```

Mirror is the default per the #199 canon: Go builds survive a dead tunnel. A foreign `GOPROXY`
or a marker-less `~/bin/go` is never overwritten without `--force` (#307 canon). Live check
2026-09-30: `go mod download` of a fresh module passes after `enable`, including with a
proxy-free environment.

## Manual internet-quality mark `srouter mark`

```bash
srouter mark ok                # "works fine right now"
srouter mark bad "video stutters"
```

A subjective verdict at the moment of feeling it, plus network context (label/knownness),
is appended to `~/Library/Logs/srouter-net-marks.jsonl` for later correlation with the
automatic metrics (watchdog ticks, netprobe legs). `good` is reserved for future automatic
labeling (no eyeball criterion for "good vs ok" yet); manually use `ok`/`bad`.

## PF domain isolation (optional)

**Goal:** packets to Proxy domains (`api.anthropic.com`, `console.anthropic.com`, `claude.ai`)
physically cannot leave via the real interface (en0/ppp0/ipsec0) — even if Claude Code forgets
`HTTPS_PROXY` or any app goes direct. PF cuts at the macOS kernel. If the proxy is down, traffic
goes nowhere (fail-closed), NOT direct.

Manage via the "Domain isolation (PF)" card in the dashboard: **Enable / Disable / Refresh IPs** buttons.
Or via CLI:

```bash
python3 isolate_firewall.py enable       # dig domains → IPs → kernel block
python3 isolate_firewall.py disable      # remove the block
python3 isolate_firewall.py refresh      # re-dig (IPs change at CloudFront/Anthropic)
python3 isolate_firewall.py status       # current state
```

**How it works ("eyes and hands"):**
- `dig @8.8.8.8 <domain>` (A) and `dig @8.8.8.8 <domain> AAAA` — resolve the domain's IPs in **both
  families** (IPv4 and IPv6). Without v6 isolation is useless: apps prefer IPv6 when AAAA exists, and
  traffic escapes via v6 past a v4-only block ("eyes": domain → IPv4 + IPv6).
- `pfctl -a com.apple/srouter_isolate -t srouter_proxy_ips -T replace <ips>` — put both families into
  the firewall table ("hands": PF guard in the kernel + a list of numbers). The PF table accepts IPv4
  and IPv6 together. Anything to these IPs via en0/ppp0/ipsec0 on ports 80/443 dies. Via the proxy (xray→VPS)
  it works: xray talks to the VPS IP, not the Claude IP.

**Two-phase boot** closes the startup window (between boot and `dig`+`pfctl`): on macOS boot, Anthropic
subnets (`160.79.104.0/21`) are blocked first — claude.ai is cut from second one, internet stays alive;
once srouter resolves concrete IPs, the block narrows to exact addresses.

### 🚨 If the internet broke

PF isolation cuts at the kernel — if something went wrong, **restore the network with one command**:

```bash
sudo pfctl -a "com.apple/srouter_isolate" -F all        # remove domain isolation rules
sudo pfctl -a "com.apple/srouter_isolate/codex" -F all  # remove codex isolation (sub-anchor)
```

If that doesn't help (or the anchor isn't at fault), **disable PF entirely** (nuclear option, restores
all network but also disables Traffic Guard throttle):

```bash
sudo pfctl -d                                     # turn PF off completely
```

After the network is back — figure out what broke (`~/Library/Logs/srouter-dashboard.err.log`), fix
it, and re-enable PF (`sudo pfctl -E`) before isolating again.

**Limitations:** blocks by IP (not SNI — SNI needs TUN/Mihomo, deferred); subnets at boot cut slightly
wider (neighboring Anthropic domains are direct-blocked, but work via proxy); IPs change → refresh
every 6 h (a stale IP in the table is harmless — we block, not permit).

### 🔒 PF codex isolation (kill-switch)

codex is a separate fail-closed boundary in the same PF kernel, but in a **sub-anchor**
`com.apple/srouter_isolate/codex` (it lives under the domain isolation above — it is only evaluated
when the latter's parent directive is active, see the limitations below). Once active, the rules cut
**direct TCP egress of codex running under system UID 503** on the physical interfaces `en0`–`en6`,
`ppp0`–`ppp1`/`ipsec0`–`ipsec2` and allow TCP to loopback SOCKS5 `127.0.0.1:10808` (→ xray → VPS); UDP and unlisted
interfaces are not covered. PF matches **only** `user 503` traffic — a wrapper bypass (PATH rename,
direct binary, foreign wrapper) that leaves codex under 501 is **not covered**, until launching under
503 becomes independent of the wrapper (see known-limitations).

**Status:** install **automatically creates** the system user `_srouter_codex` (uid 503, non-login:
`UserShell=/usr/bin/false`, `NFSHomeDirectory=/var/empty`, dedicated gid 503) and loads the ruleset
into the sub-anchor (matching by `user 503`). This is **infrastructure**, not an active guard — see
the known-limitations below (until any condition is met, no codex process is protected). Doctor
surfaces the state via the `codex-isolation (PF kill-switch)` check.

**Known-limitations (why standby today, not a full kill-switch):**

1. **Codex still runs under your user UID (501), not 503** — the PF rules are loaded but idle (they
   match only uid 503 traffic, which no process currently generates). Wiring
   `sudo -u _srouter_codex` into the wrapper is a separate follow-up.
2. **Codex.app (GUI/Cocoa)** is not covered (isolation under a non-login UID is problematic for a
   Cocoa app, design #167 §7 R1) — codex CLI only.
3. **Domain PF isolation (above) enabled.** The sub-anchor is only evaluated when the parent directive
   `anchor "codex"` is present, which lives in the strict/working ruleset of domain isolation. macOS
   wildcard anchors do not descend recursively — without domain isolation the sub-anchor is **never
   evaluated at all**, even if its ruleset is loaded (see the comment in `isolate_firewall.py`).
4. **Traffic over TCP on `en0`–`en6`/`ppp0`–`ppp1`/`ipsec0`–`ipsec2`.** This is **not a closed invariant across all
   interfaces**: `utun` tunnels are intentionally excluded (a block would kill the proxy itself), and
   higher-numbered `en*`/`ppp*`/`ipsec*` plus **any UDP** are not covered. The real block surface is the TCP
   egress on the listed physical interfaces.

Until these limitations are closed, the only live guard against direct codex egress stays the
SOCKS5 wrappers + scoped VSCode env (layer 2 above). Remove manually: `sudo pfctl -a "com.apple/srouter_isolate/codex" -F all`
(PF rules) and/or `/usr/sbin/sysadminctl interactive -deleteUser _srouter_codex` (system user, if uninstall did not
remove it).


## Integrations

| Tool | Wiring |
|---|---|
| **Claude Code** | `HTTPS_PROXY=http://127.0.0.1:8118` in `~/.claude/settings.json` |
| **Codex** | **straight to xray** (`socks5h://127.0.0.1:10808`) via several live paths that bypass privoxy: a CLI env wrapper, the SYSTEM macOS SOCKS proxy of the active network service for the App Chromium shell (normal Dock launch — `srouter doctor`/`srouter system-proxy repair` fix a disabled/wrong SOCKS endpoint without reinstalling), the `com.srouter.codenv` LaunchAgent (gui-domain residual cleanup — 2026-10-07 contract: ambient proxy is seeded in no layer; historically #189/#190 gui-SOCKS5 env for ChatGPT.app's Rust app-server), and scoped VSCode `http.proxy` (the `openai.chatgpt` extension, #185; only if install updated an existing settings.json); + **a PF kill-switch in the kernel** (#168) as the future fail-closed boundary (cuts codex direct TCP egress on en0–en6/ppp0–ppp1/ipsec0–2, allowing TCP to loopback SOCKS5; dormant today — the uid 503 user is already created by install (#186), and activation requires full activation: launching codex under uid 503 **independently of the wrapper** (not via wrapper sudo -u) + domain isolation + TCP on en/ppp/ipsec, a separate follow-up). `[network] proxy_url` in `~/.codex/config.toml` is dead in codex 0.146 (it configures the execution-scoped sandbox proxy for spawned `codex` subprocesses, not the client) — hence the CLI wrapper + system SOCKS + VSCode http.proxy. `~/bin/codex-app-proxy` remains a manual fallback, not the primary launch path. See the "Codex isolation" section. |
| **git / gh** | scoped git proxy `http.https://github.com.proxy → socks5h://127.0.0.1:10808` (xray, `git_proxy.py`); gh works **direct** via its Go stack (GFW does not cut it) → for VPS-independence: `gh` with `env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy` (both cases), `git` with `git -c http.https://github.com.proxy=` (env -u does NOT touch git-config) — see "gh / git: direct access" |
| **Browser** | system SOCKS5 `127.0.0.1:10808` |

---

*srouter — adaptive routing & throttle bypass. Fast, resilient, self‑optimizing access.*
