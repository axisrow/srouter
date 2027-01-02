#!/bin/zsh
# srouter: codex-app-proxy wrapper (managed)
#
# Один вход Xray. Chromium использует SOCKS5, HTTP(S) клиентов приложения
# обслуживает тот же порт через HTTP CONNECT. Node не принимает SOCKS в HTTPS_PROXY.
# URL — из clients.chatgpt_app в srouter.local.json (#465); Chromium-форма выводится
# установщиком (socks5h → socks5).
#
# Запускает оригинальный App с прокси-флагами. Уже открытое приложение нужно штатно перезапустить.
#
# Ставится srouter install в ~/bin/codex-app-proxy.
# Первый комментарий — маркер srouter (uninstall удаляет только своё).
set -eu

APP_BUNDLE=""
APP_ID=""
APP_EXEC=""
APP_EXEC_NAME=""
for candidate in "/Applications/ChatGPT.app" "/Applications/Codex.app"; do
  [[ -d "$candidate" ]] || continue
  candidate_id=$(/usr/bin/plutil -extract CFBundleIdentifier raw -expect string -o - "$candidate/Contents/Info.plist" 2>/dev/null || true)
  candidate_executable=$(/usr/bin/plutil -extract CFBundleExecutable raw -expect string -o - "$candidate/Contents/Info.plist" 2>/dev/null || true)
  [[ -n "${candidate_id//[[:space:]]/}" ]] || continue
  case "$candidate_executable" in
    ""|.|..|*/*|*$'\0'*) continue ;;
  esac
  candidate_exec="$candidate/Contents/MacOS/$candidate_executable"
  [[ -f "$candidate_exec" && -x "$candidate_exec" ]] || continue
  APP_BUNDLE="$candidate"
  APP_ID="$candidate_id"
  APP_EXEC="$candidate_exec"
  APP_EXEC_NAME="$candidate_executable"
  break
done
LOG="/tmp/codex-app-proxy.log"
CHROMIUM_PROXY_URL="__SROUTER_CODEX_APP_CHROMIUM_PROXY_URL__"
APP_PROXY_URL="__SROUTER_CODEX_PROXY_URL__"
APP_HTTP_PROXY_URL="__SROUTER_CODEX_APP_HTTP_PROXY_URL__"
LOOPBACK="__SROUTER_CODEX_NO_PROXY__"

if [[ -z "$APP_BUNDLE" || -z "$APP_ID" || ! -f "$APP_EXEC" || ! -x "$APP_EXEC" ]]; then
  print -ru2 -- "ChatGPT.app/Codex.app not found or not executable: ${APP_BUNDLE:-none}"
  exit 1
fi

if /usr/bin/pgrep -x "$APP_EXEC_NAME" >/dev/null 2>&1; then
  print -ru2 -- "$APP_BUNDLE уже запущено. Заверши его штатно и повтори запуск через этот wrapper."
  exit 1
fi

# Chromium обрезает пробелы с обеих сторон аргумента и признаёт префиксом и «--», и «-»
# (base/command_line.cc, kSwitchPrefixes), последний дубль побеждает. Сравниваем имя switch
# так же — иначе «-proxy-server=…» или «--no-proxy-server » обходят запрет.
setopt extendedglob
for arg in "$@"; do
  trimmed="${${arg##[[:space:]]#}%%[[:space:]]#}"
  flag="${trimmed%%=*}"
  [[ "$flag" == -* ]] || continue
  case "${flag##-#}" in
    no-proxy-server|proxy-server|proxy-bypass-list|proxy-pac-url|proxy-auto-detect)
      print -ru2 -- "srouter: нельзя переопределять маршрут управляемого запуска."
      exit 2
      ;;
  esac
done

# Доступность локального входа проверяем до open. Маршрут дочерних процессов проверяет аудит.
if ! /usr/bin/nc -z -G 3 "__SROUTER_APP_PROXY_HOST__" "__SROUTER_APP_PROXY_PORT__" >/dev/null 2>&1; then
  print -ru2 -- "srouter: локальный прокси недоступен. Приложение не запущено."
  # Запуск из Dock-launcher'а не имеет stderr — причина отказа остаётся в логе.
  print -r -- "[$(date '+%Y-%m-%dT%H:%M:%S%z')] Refused $APP_BUNDLE: локальный прокси недоступен (__SROUTER_APP_PROXY_HOST__:__SROUTER_APP_PROXY_PORT__)" >>"$LOG"
  exit 1
fi

{
  print -r -- ""
  print -r -- "[$(date '+%Y-%m-%dT%H:%M:%S%z')] Starting $APP_BUNDLE with --proxy-server=$CHROMIUM_PROXY_URL"
} >>"$LOG"

/usr/bin/open -a "$APP_BUNDLE" \
  --env "NODE_USE_ENV_PROXY=1" \
  --env "HTTP_PROXY=$APP_HTTP_PROXY_URL" --env "HTTPS_PROXY=$APP_HTTP_PROXY_URL" --env "ALL_PROXY=$APP_PROXY_URL" \
  --env "http_proxy=$APP_HTTP_PROXY_URL" --env "https_proxy=$APP_HTTP_PROXY_URL" --env "all_proxy=$APP_PROXY_URL" \
  --env "NO_PROXY=$LOOPBACK" --env "no_proxy=$LOOPBACK" \
  --args "--proxy-server=$CHROMIUM_PROXY_URL" "$@"

print -r -- "open принял запрос запуска $APP_BUNDLE, маршрут не проверен. После загрузки чата проверь сокеты Chromium, NodeService и Rust: srouter doctor и srouter proxy-policy observed."
print -r -- "Для Dock: srouter wrappers chatgpt-env install (zsh, NodeService). При VPN проверь srouter system-proxy status и SOCKS только активной службы VPN."
print -r -- "Log: $LOG"
