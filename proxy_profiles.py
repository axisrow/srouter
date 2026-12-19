"""Профили аудита и PolicyLab. Тип исполняемого файла устанавливает вызывающая сторона."""
import hashlib
import json

TOOLS = frozenset(("git", "gh", "go", "ssh", "node_repl", "node", "sandbox"))
ELECTRON = {
    "--utility-sub-type=network.mojom.NetworkService": ("chromium", "NetworkService"),
    "--utility-sub-type=node.mojom.NodeService": ("desktop-node", "NodeService"),
    "--utility-sub-type=storage.mojom.StorageService": ("desktop-storage", "StorageService"),
    "--type=renderer": ("desktop-renderer", "renderer"),
    "--type=gpu-process": ("desktop-gpu", "GPU"),
}
# Ключ режима — отсортированные признаки. Комбинации без точного совпадения закрыты.
ROLES = {
    "browser": {"": "desktop-helpers"},
    "desktop-helpers": {flag: role for flag, (role, _) in ELECTRON.items()},
    "desktop": {"": "desktop", "app-server": "desktop", "app-server daemon": "desktop",
                "exec-server": "desktop-exec", "sandbox": "tool-sandbox"},
    "codex-ide": {"": "codex-ide", "app-server": "codex-ide", "app-server daemon": "codex-ide",
                  "sandbox": "tool-sandbox"},
    "codex": {"": "codex", "app-server": "codex-server", "app-server daemon": "codex-daemon",
              "sandbox": "tool-sandbox"},
    "codex-ao": {"": "codex-ao", "app-server": "codex-ao-server", "app-server daemon": "codex-ao-daemon",
                 "exec-server": "codex-ao-exec", "sandbox": "tool-sandbox"},
    "ao": {"": "ao"},
    **{"tool-" + tool: {"": "tool-" + tool} for tool in sorted(TOOLS)},
}
PROFILES = frozenset(p for modes in ROLES.values() for p in modes.values())
CLIENTS = frozenset(p for p in PROFILES if not p.startswith("tool-") and p != "ao")
# codex-ao — результат проверки родителей, не допустимая привязка бинарника.
BINARY_KINDS = frozenset(ROLES) - {"codex-ao"}
CATALOG_VERSION = hashlib.sha256(json.dumps(ROLES, sort_keys=True).encode()).hexdigest()


def flags(arguments):
    """Только признаки роли до команды или полезной нагрузки. Не сохраняем исходный argv."""
    result = set()
    listen = False
    for arg in arguments:
        if arg in ("--", "resume", "exec"):
            break
        if arg.startswith("--listen=unix:") or (listen and arg.startswith("unix://")):
            result.add("daemon")
        listen = arg == "--listen"
        if arg in ("app-server", "exec-server", "sandbox", "daemon") or arg in ELECTRON:
            result.add(arg)
    return result


def resolve(kind, markers, *, ao=False):
    if kind not in BINARY_KINDS:
        return "unknown"
    if kind == "codex" and ao:
        kind = "codex-ao"
    return ROLES[kind].get(" ".join(sorted(markers)), "unknown")


def source(profile):
    """Где искать настройку. Её наличие и реальный путь проверяются отдельно."""
    if profile == "ao":
        return "AO / scmProxyUrl"
    if profile.startswith("codex-ao"):
        return "codexProxyUrl"
    if profile == "codex-ide":
        return "IDE"
    if profile.startswith("codex"):
        return "clients.codex_cli"
    if profile == "chromium":
        return "--proxy-server / scutil"
    if profile.startswith("desktop"):
        return "clients.chatgpt_app"
    if profile.startswith("tool-"):
        # node_repl запускает Codex как MCP-сервер: прокси берёт только из своей таблицы env,
        # значение — из настройки клиента (issue #492). Остальные инструменты — своим окружением.
        if profile == "tool-node_repl":
            return "clients.chatgpt_app · mcp_servers.node_repl.env"
        return "tool-specific / env"
    return "unknown"
