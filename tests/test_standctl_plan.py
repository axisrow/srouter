"""Контракт сценария standctl (standctl.json).

README `tests/macos/README.md` обещает: нет в госте программы или адреса — шаг blocked (exit 77),
а не упавший прогон. Стенд гоняется редко, поэтому рассинхрон ловится в полном прогоне сюиты.
"""
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
# Есть в любой чистой macOS или кладутся в снимок самим standctl.
ALWAYS_PRESENT = {"/bin/cp", "/usr/bin/sw_vers", "/usr/sbin/sysctl", "./.standctl/uv"}


def unguarded_steps(plan):
    """Шаги без условия blocked: программа гостя напрямую либо /bin/sh без `exit 77`."""
    out = []
    for profile, spec in plan["profiles"].items():
        for step in spec["steps"]:
            argv = step.get("argv")
            if not argv:
                continue
            if "/bin/sh" in argv:
                script = argv[argv.index("/bin/sh") + 2]
            elif argv[0] in ALWAYS_PRESENT:
                continue
            else:
                script = ""
            if "exit 77" not in script:
                out.append((profile, step["name"]))
    return out


def missing_targets(plan):
    """Пути и id тестов из шагов, которых больше нет в репозитории."""
    missing = []
    for spec in plan["profiles"].values():
        for step in spec["steps"]:
            # Цель — отдельный элемент argv или часть sh-скрипта шага (wss).
            for target in re.findall(r"tests/[\w./:\[\]-]+", " ".join(step.get("argv", []))):
                path, _, name = target.partition("::")
                name = name.rpartition("::")[-1].partition("[")[0]
                source = ROOT / path
                if not source.is_file() or (name and f"def {name}(" not in source.read_text()):
                    missing.append(target)
    return missing


def test_shell_steps_declare_blocked_condition():
    assert unguarded_steps(json.loads((ROOT / "standctl.json").read_text())) == []


def test_listed_test_targets_exist():
    assert missing_targets(json.loads((ROOT / "standctl.json").read_text())) == []
