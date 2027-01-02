"""Regress-гвард экстракции srouter.py → srouter_cli/srouter_launchd/codex_wrappers (#228).

Экстракция — перенос, не редизайн. Прошлая попытка (PR #232) прошла hasattr-гвард и
при этом уронила 50 тестов: тела команд были заменены на `print("TODO")`, а build_parser()
пересобран с нуля и потерял флаги (--state/--xray-config/--adopt/--json/...).
`hasattr(srouter, "cmd_sync")` одинаково доволен и заглушкой, и реализацией.

Поэтому гвард ПОВЕДЕНЧЕСКИЙ и снимает поверхность CLI с самого парсера рекурсивно
(включая вложенные sub-subcommands routing/privoxy/privoxy audit), а не перечисляет
её руками — иначе гвард фиксирует представление автора о CLI, а не сам CLI.

Проверяется то, что реально ломалось в #232:
1. Полная рекурсивная поверхность парсера: пути подкоманд + флаги + type/default.
2. Диспетчеризация set_defaults(func=...) ведёт в реальные команды.
3. Команды — не заглушки (нет TODO, тело не вырождено).
4. Идентичность объектов при re-export (ловит двустороннюю делегацию srouter ↔ srouter_cli).

Достроено в #259 (когда srouter_cli наконец появился и пункт 4 ожил):
5. Отсутствие цикла по AST: ни один модуль ниже по цепочке не импортирует srouter.
6. Владелец привилегированного слоя — srouter_privileged (вариант 1 issue #259), а не
   srouter/srouter_cli: от него зависят ОБЕ стороны, поэтому цикла не возникает.
7. Контракт моков: патч модуля-ВЛАДЕЛЬЦА действует, патч re-export'а — нет. Это самый
   опасный класс регрессии экстракции, потому что он ТИХИЙ (AttributeError не будет,
   а реальная реализация выполнится против машины разработчика).

Полный `pytest tests/` (1817 passed на f7469b4) — внешний гвард поверх этого.
"""

from __future__ import annotations

import argparse
import ast
import importlib
import inspect
import textwrap

import pytest

# Жёсткий импорт, НЕ importorskip: с #259 эти модули — обязательные зависимости
# самого srouter. importorskip превратил бы весь гвард в тихий skip ровно в том
# случае, ради которого он написан (модуль сломан/не импортируется).
import srouter
import srouter_cli
import srouter_privileged


COMMAND_FUNCS = [
    "cmd_install",
    "cmd_uninstall",
    "cmd_start",
    "cmd_stop",
    "cmd_restart",
    "cmd_status",
    "cmd_doctor",
    "cmd_proxy_policy",
    "cmd_system_proxy",
    "cmd_sync",
    "cmd_privoxy",
    "cmd_routing",
    "cmd_node",
    "cmd_github_direct",
    "cmd_ao_codex_proxy",
    "cmd_go_proxy",
    "cmd_steam_proxy",
]


def _subparsers_action(parser):
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action
    return None


def _walk(parser, path=()):
    """Рекурсивно обойти парсер: (путь_подкоманд, парсер)."""
    yield path, parser
    sub = _subparsers_action(parser)
    if sub is None:
        return
    for name, subparser in sub.choices.items():
        yield from _walk(subparser, path + (name,))


def _surface(parser):
    """Снимок поверхности CLI: путь -> {dest: (option_strings, type, default, required)}.

    Это и есть контракт экстракции: перенос обязан сохранить его целиком.
    """
    snap = {}
    for path, p in _walk(parser):
        opts = {}
        for a in p._actions:
            if isinstance(a, (argparse._HelpAction, argparse._SubParsersAction)):
                continue
            opts[a.dest] = (
                tuple(sorted(a.option_strings)),
                getattr(a.type, "__name__", None),
                a.default,
                a.required,
            )
        snap[path] = opts
    return snap


@pytest.fixture(scope="module")
def parser():
    return srouter.build_parser()


@pytest.fixture(scope="module")
def surface(parser):
    return _surface(parser)


class TestParserSurface:
    """Поверхность парсера переносится целиком, а не пересобирается."""

    def test_top_level_subcommands(self, surface):
        top = {p[0] for p in surface if len(p) == 1}
        assert top == {
            "install", "uninstall", "start", "stop", "restart",
            "status", "doctor", "sync", "system-proxy", "routing", "privoxy",
            "netprobe", "git-proxy", "go-proxy", "proxy-policy",
            "steam-proxy",
            "mark",  # 2026-10-04: ручная отметка качества интернета → MARKS_LOG
            "protect",  # 2026-10-09: вкл/выкл PF-изоляции Anthropic (on/off/status + алиасы)
            "node",  # 2026-10-11: смена активного узла (use; canonical/adopt-surgical)
            "github-direct",  # 2026-10-11: путь github (on/off/status; три списка)
            "speedtest",  # 2026-10-12: ручной замер скорости (журнал сеть+VPN, --list)
            "ssh",  # 2026-11-02 #438: SSH через туннель (route on|off|status, setup, status)
            "ao-codex-proxy",
            "wrappers",  # 2026-11-03 #410: точечный repair gui-wrapper'ов (repair) — исполняемый совет doctor
            "node-repl-proxy",  # 2026-12-18 #492: прокси окружения MCP node_repl (status/restore/rollback)
        }

    def test_nested_subcommand_paths_preserved(self, surface):
        """routing/privoxy имеют вложенные sub-subcommands — они тоже часть контракта."""
        paths = set(surface)
        for expected in (
            ("routing", "add-domain"),
            ("routing", "remove-domain"),
            ("routing", "list"),
            ("node", "use"),
            ("github-direct", "on"),
            ("github-direct", "off"),
            ("github-direct", "status"),
            ("system-proxy", "status"),
            ("system-proxy", "repair"),
            ("system-proxy", "restore"),
            ("git-proxy", "status"),
            ("git-proxy", "enable"),
            ("git-proxy", "disable"),
            ("go-proxy", "status"),
            ("go-proxy", "enable"),
            ("go-proxy", "disable"),
            ("protect", "on"),
            ("protect", "off"),
            ("protect", "status"),
            ("privoxy", "status"),
            ("privoxy", "protect"),
            ("privoxy", "start"),
            ("privoxy", "stop"),
            ("privoxy", "restart"),
            ("privoxy", "unprotect"),
            ("privoxy", "audit"),
            ("privoxy", "audit", "install"),
            ("privoxy", "audit", "status"),
            ("privoxy", "audit", "report"),
            ("privoxy", "audit", "uninstall"),
            ("node-repl-proxy", "status"),
            ("node-repl-proxy", "restore"),
            ("node-repl-proxy", "rollback"),
        ):
            assert expected in paths, f"Потеряна подкоманда {'/'.join(expected)}"

    @pytest.mark.parametrize(
        "path,dest",
        [
            (("install",), "state"),
            (("install",), "prefix"),
            (("install",), "launchagents_dir"),
            (("install",), "python"),
            (("install",), "yes"),
            (("install",), "force_endpoint_overwrite"),
            (("uninstall",), "yes"),
            (("status",), "state"),
            (("doctor",), "state"),
            (("sync",), "state"),
            (("sync",), "xray_config"),
            (("system-proxy", "status"), "state"),
            (("system-proxy", "repair"), "state"),
            (("system-proxy", "restore"), "state"),
            (("routing", "list"), "outbound"),
            (("routing", "list"), "xray_config"),
            (("routing", "add-domain"), "host"),
            (("routing", "add-domain"), "adopt"),
            (("node", "use"), "name"),
            (("node", "use"), "state"),
            (("node", "use"), "xray_config"),
            (("github-direct", "on"), "state"),
            (("github-direct", "on"), "xray_config"),
            (("privoxy", "protect"), "strict"),
            (("privoxy", "protect"), "prefix"),
            (("privoxy", "audit", "report"), "limit"),
            (("privoxy", "audit", "report"), "json"),
            (("privoxy", "audit", "uninstall"), "purge_log"),
        ],
    )
    def test_flag_present_on_its_subcommand(self, surface, path, dest):
        """Флаги висят именно на своих подкомандах (в #232 они исчезли/переехали)."""
        assert path in surface, f"Нет подкоманды {'/'.join(path)}"
        assert dest in surface[path], f"Потерян флаг {dest} у {'/'.join(path) or 'root'}"

    def test_report_limit_keeps_int_type(self, surface):
        """--limit имеет type=int: потеря типа тихо ломает валидацию 1..1000."""
        assert surface[("privoxy", "audit", "report")]["limit"][1] == "int"

    @pytest.mark.parametrize(
        "argv",
        [
            ["install", "--state", "/tmp/s", "--prefix", "/tmp/p"],
            ["install", "--python", "/usr/bin/python3", "-y"],
            ["install", "--force-endpoint-overwrite"],
            ["status", "--launchagents-dir", "/tmp/la"],
            ["sync", "--xray-config", "/tmp/c"],
            ["system-proxy", "status"],
            ["system-proxy", "repair", "--state", "/tmp/s"],
            ["system-proxy", "restore"],
            ["routing", "list", "--outbound", "reality-out"],
            ["routing", "add-domain", "example.com", "--adopt"],
            ["routing", "add-ip", "78.47.183.125"],
            ["routing", "remove-ip", "78.47.183.125", "1.2.3.4"],
            ["privoxy", "protect", "--strict"],
            ["privoxy", "audit", "report", "--limit", "10", "--json"],
            ["privoxy", "audit", "uninstall", "--purge-log"],
        ],
    )
    def test_real_invocations_parse(self, parser, argv):
        """Реальные вызовы CLI. В #232 такие падали с SystemExit 2."""
        parser.parse_args(argv)


class TestDispatchContract:
    """Диспетчеризация идёт через set_defaults(func=...) и ведёт в живые команды."""

    @pytest.mark.parametrize(
        "argv,expected",
        [
            (["install"], "cmd_install"),
            (["uninstall"], "cmd_uninstall"),
            (["start"], "cmd_start"),
            (["stop"], "cmd_stop"),
            (["restart"], "cmd_restart"),
            (["status"], "cmd_status"),
            (["doctor"], "cmd_doctor"),
            (["system-proxy", "status"], "cmd_system_proxy"),
            (["sync"], "cmd_sync"),
            (["routing", "list"], "cmd_routing"),
            (["node", "use", "sg-1"], "cmd_node"),
            (["github-direct", "on"], "cmd_github_direct"),
            (["github-direct", "status"], "cmd_github_direct"),
            (["privoxy", "status"], "cmd_privoxy"),
            (["privoxy", "audit", "status"], "cmd_privoxy"),
            (["go-proxy", "status"], "cmd_go_proxy"),
            (["steam-proxy", "status"], "cmd_steam_proxy"),
            (["go-proxy", "enable"], "cmd_go_proxy"),
            (["go-proxy", "disable"], "cmd_go_proxy"),
        ],
    )
    def test_func_default_points_at_command(self, parser, argv, expected):
        args = parser.parse_args(argv)
        assert getattr(args, "func", None) is getattr(srouter, expected), (
            f"{'/'.join(argv)} не диспетчеризуется в {expected}"
        )

    def test_routing_reads_dests_the_parser_provides(self, parser):
        """В #232 парсер давал action/domain, а cmd_routing читал routing_subcommand/host."""
        args = parser.parse_args(["routing", "add-domain", "example.com"])
        src = inspect.getsource(srouter.cmd_routing)
        for attr in ("routing_subcommand", "host", "xray_config", "outbound", "adopt"):
            if f"args.{attr}" in src or f'"{attr}"' in src:
                assert hasattr(args, attr), (
                    f"cmd_routing читает {attr}, но парсер его не создаёт"
                )

    @pytest.mark.parametrize(
        "subcmd,ip_action",
        [("add-ip", "add"), ("remove-ip", "remove")],
    )
    def test_routing_ip_subcommands_dispatch_ips_to_apply(
            self, parser, monkeypatch, tmp_path, subcmd, ip_action):
        """add-ip/remove-ip идут в routing_apply через ips (доменный аргумент не участвует)."""
        import local_state
        seen = {}

        def fake_apply(hosts, **kw):
            seen["hosts"] = hosts
            seen.update(kw)
            return {"ok": True, "changed": True, "err": ""}

        monkeypatch.setattr(local_state, "routing_apply", fake_apply)
        args = parser.parse_args([
            "routing", subcmd, "78.47.183.125", "1.2.3.4",
            "--xray-config", str(tmp_path / "c.json"),
            "--state", str(tmp_path / "s.json"),
        ])
        rc = args.func(args)
        assert rc == 0
        assert seen["hosts"] is None, "ip-подкоманда не должна трогать доменный состав"
        assert seen["ips"] == ["78.47.183.125", "1.2.3.4"]
        assert seen["ip_action"] == ip_action


class TestCommandsAreNotStubs:
    """Тела команд перенесены, а не заменены на print(TODO)."""

    @pytest.mark.parametrize("name", COMMAND_FUNCS)
    def test_no_todo_placeholder(self, name):
        src = inspect.getsource(getattr(srouter, name))
        assert "TODO" not in src, f"{name} — заглушка с TODO, тело не перенесено"

    @pytest.mark.parametrize("name", COMMAND_FUNCS)
    def test_body_does_real_work(self, name):
        """Заглушка отличается не длиной, а тем, что ничего не делает.

        Порог по числу строк был бы домыслом (живой cmd_doctor — всего 4 строки тела).
        Признак заглушки из #232: тело сводится к print+return, без единого вызова
        в доменную логику. Требуем, чтобы команда что-то ВЫЗЫВАЛА помимо print.
        """
        tree = ast.parse(textwrap.dedent(inspect.getsource(getattr(srouter, name))))
        calls = [
            n for n in ast.walk(tree)
            if isinstance(n, ast.Call)
            and not (isinstance(n.func, ast.Name) and n.func.id == "print")
        ]
        assert calls, (
            f"{name}: тело состоит из print/return — заглушка, реализация не перенесена"
        )


class TestReexportIdentity:
    """re-export отдаёт ТОТ ЖЕ объект, что и модуль-владелец.

    Ловит двустороннюю делегацию: в #232 srouter импортировал cmd_* из srouter_cli
    и тут же определял свои cmd_*, а srouter_cli звал обратно srouter.__dict__[name].
    """

    @pytest.mark.parametrize("name", COMMAND_FUNCS + ["build_parser", "main"])
    def test_no_shadowing(self, name):
        assert hasattr(srouter_cli, name), (
            f"{name} отсутствует в srouter_cli — команда не перенесена"
        )
        assert getattr(srouter, name) is getattr(srouter_cli, name), (
            f"srouter.{name} и srouter_cli.{name} — разные объекты (затенение/делегация)"
        )

    def test_no_delegation_back_into_srouter(self):
        src = inspect.getsource(srouter_cli)
        assert "from srouter import __dict__" not in src, (
            "srouter_cli делегирует обратно в srouter — циклическая зависимость"
        )


class TestReexportSurfaceIsComplete:
    """Ни одно имя, доступное как srouter.X до экстракции, не пропало (#259).

    Канон star-import-reexport-contract: контракт — это ВСЯ поверхность модуля, включая
    имена, которые кажутся «случайными» (argparse/os/version/PackageNotFoundError попали
    в поверхность как побочный эффект import'ов). Судить «этим никто не пользуется» —
    домысел; гвард сравнивает с реальным до-экстракционным срезом из git.
    """

    # Срез публичной поверхности srouter.py на f7469b4 (коммит перед экстракцией #259),
    # снятый по AST: def/class + module-level присваивания + все импортированные имена.
    # Список зафиксирован намеренно: читать git из теста — хрупко (пустой clone, shallow).
    # Включая `annotations`: `from __future__ import annotations` связывает настоящий объект
    # _Feature, то есть это такой же атрибут модуля, как остальные (проверено, не домысел).
    # #416: _prompt_choice (квиз adopt/overwrite/skip) и _reclaimable_resolves_all_conflicts
    # удалены осознанно — интерактив install упрощён до y/N; гвард охраняет от СЛУЧАЙНОЙ потери,
    # контрактные удаления фиксируются здесь явно.
    BASELINE = {
        "CHOICES",
        "annotations", "CODEX_CLI_WRAPPER_LEGACY_NAME", "CODEX_CLI_WRAPPER_NAME", "CODEX_ENV_LABEL",
        "CODEX_ENV_MARKER", "CODEX_NO_PROXY", "CODEX_NO_PROXY_LOOPBACK",
        "CODEX_WRAPPERS", "InstallEnv", "LAUNCHAGENT_LABEL", "LAUNCHCTL", "OSASCRIPT",
        "PPP_HOOK_MARKER", "PPP_HOOK_PATH", "PackageNotFoundError", "Path",
        "ZSHRC_CODEX_FUNC_MARKER_BEGIN", "ZSHRC_CODEX_FUNC_MARKER_END", "ZSHRC_PATH_MARKER",
        "_CODEX_FUNC_BLOCK", "_active_route_ip_for_removal", "_codex_bin_path",
        "_codex_wrapper_path", "_codex_zsh_target_installed", "_ensure_home_bin_in_path",
        "_env_from_args", "_has_launchagent_marker", "_install_codex_isolation",
        "_install_codex_wrappers", "_install_codex_zsh_function", "_install_generic_launchagent",
        "_install_launchctl_env", "_install_one_wrapper", "_install_ppp_hook", "_is_ip_literal",
        "_is_loaded", "_is_privileged_cmd", "_launchd_domain", "_launchd_is_loaded",
        "_launchd_reload", "_looks_like_managed_codex_wrapper", "_migrate_legacy_codex_cli_wrapper",
        "_prompt_bool", "_read_routing_domains",
        "_remove_active_split_route",
        "_remove_codex_isolation", "_remove_codex_wrappers", "_remove_codex_zsh_function",
        "_remove_home_bin_from_path", "_remove_launchctl_env", "_remove_one_wrapper",
        "_remove_ppp_hook", "_routing_has_marker", "_to_osascript", "_version_string",
        "_write_text_atomic", "_zshrc_path", "apply_install", "apply_uninstall", "argparse",
        "build_parser", "build_plan", "build_uninstall_plan", "claude_proxy", "cmd_doctor",
        "cmd_install", "cmd_privoxy", "cmd_restart", "cmd_routing", "cmd_start", "cmd_status",
        "cmd_stop", "cmd_sync", "cmd_uninstall", "format_plan", "format_uninstall_plan",
        "git_proxy", "health", "json", "local_state", "main", "make_privileged_runner", "os",
        "populate_known_markers", "port_open", "privileged_ops", "privoxy_audit",
        "privoxy_system", "run", "sys", "version", "vscode_proxy",
    }

    @pytest.mark.parametrize("name", sorted(BASELINE))
    def test_name_still_reachable_on_srouter(self, name):
        assert hasattr(srouter, name), (
            f"srouter.{name} пропал при экстракции — регресс star-import-reexport-contract"
        )


class TestNoImportCycle:
    """Зависимости однонаправленны: srouter → srouter_cli → srouter_privileged (#259).

    Обратный импорт (`import srouter` где-либо ниже по цепочке) — тот самый цикл, ради
    обхода которого в #232 появилась двусторонняя делегация. Проверяем по AST: строковый
    grep не отличит `import srouter_cli` от `import srouter`.
    """

    @pytest.mark.parametrize("module_name", ["srouter_cli", "srouter_privileged",
                                             "srouter_launchd", "codex_wrappers"])
    def test_downstream_module_never_imports_srouter(self, module_name):
        module = importlib.import_module(module_name)
        tree = ast.parse(inspect.getsource(module))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        assert "srouter" not in imported, (
            f"{module_name} импортирует srouter — цикл srouter → {module_name} → srouter"
        )


class TestPrivilegedLayerOwnership:
    """Привилегированный слой живёт в srouter_privileged (#259, вариант 1).

    Он нужен ОБЕИМ сторонам (srouter_cli зовёт, srouter переэкспортирует). Оставь его
    в srouter.py — получишь цикл; оставь в srouter_cli — владельцем CLI-модуля станут
    обёртки над privileged_ops, которым там не место.
    """

    @pytest.mark.parametrize("name", ["_env_from_args", "make_privileged_runner",
                                      "_is_privileged_cmd", "_to_osascript", "OSASCRIPT"])
    def test_owned_by_privileged_module(self, name):
        owner_obj = getattr(srouter_privileged, name)
        assert getattr(srouter, name) is owner_obj, f"srouter.{name} — не объект владельца"
        assert getattr(srouter_cli, name) is owner_obj, f"srouter_cli.{name} — не объект владельца"

    @pytest.mark.parametrize("name", ["_env_from_args", "make_privileged_runner",
                                      "_is_privileged_cmd", "_to_osascript"])
    def test_defined_in_privileged_module(self, name):
        assert getattr(srouter_privileged, name).__module__ == "srouter_privileged", (
            f"{name} лишь переэкспортирован из srouter_privileged, а определён в другом модуле"
        )


class TestMockOwnershipContract:
    """Патч ставится на модуль-ВЛАДЕЛЕЦ команды, а не на re-export (#259).

    Самый опасный класс регрессии этой экстракции — ТИХИЙ: `monkeypatch.setattr(srouter,
    "apply_install", ...)` не бросит AttributeError (имя на srouter есть — re-export), но
    cmd_install резолвит его в globals srouter_cli → выполнится РЕАЛЬНЫЙ apply_install
    против машины разработчика. Тест фиксирует обе половины инварианта: патч владельца
    действует, патч re-export'а — нет. Вторая половина и есть причина, по которой 44 мока
    в 5 файлах были перенацелены на srouter_cli.
    """

    def test_patch_on_owner_module_takes_effect(self, monkeypatch):
        """Смотрим в __globals__ функции — именно оттуда cmd_install берёт имя в рантайме."""
        sentinel = object()
        monkeypatch.setattr(srouter_cli, "build_plan", sentinel)
        assert srouter_cli.cmd_install.__globals__["build_plan"] is sentinel, (
            "патч srouter_cli.build_plan не виден cmd_install — сломана связка владельца"
        )

    def test_patch_on_reexport_is_a_noop_for_commands(self, monkeypatch):
        sentinel = object()
        monkeypatch.setattr(srouter, "build_plan", sentinel)
        assert srouter_cli.cmd_install.__globals__["build_plan"] is not sentinel, (
            "патч srouter.build_plan повлиял на cmd_install — значит владелец имени снова "
            "srouter, и экстракция не состоялась (либо появилась двусторонняя делегация)"
        )
