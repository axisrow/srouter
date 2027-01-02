"""Bounded Xray recovery policy. All machine effects are supplied by the caller.

Desired state is explicit, never inferred from a missing process or a failed
network probe. The same config flock serializes desired changes and one
recovery attempt with routing transactions. No stop, restart, sudo, or network
health check is part of this policy.
"""
from __future__ import annotations

import errno
import json
import plistlib
import re
import socket
import os
import stat
import tempfile
from dataclasses import asdict, dataclass, replace
from pathlib import Path

TICK_SECONDS = 3
_BACKOFF_SECONDS = (10, 30, 60, 120)
_STABLE_SECONDS = 30
# Permit small scheduler jitter, but not a missed 3-second observation.
_MAX_HEALTHY_GAP_SECONDS = TICK_SECONDS + 1
_LABELS = frozenset(("sh.brew.xray", "homebrew.mxcl.xray"))
_RECORD_VERSION = 1
_RECORD_MAX_BYTES = 4096
_UNSPECIFIED = object()


@dataclass(frozen=True)
class DesiredState:
    uid: int
    config_path: str
    enabled: bool
    attempts: int = 0
    last_attempt: float = 0.0
    not_before: float = 0.0
    stable_since: float = 0.0
    last_healthy: float = 0.0


@dataclass(frozen=True)
class Observation:
    """A trusted adapter's exact local service facts; not a network verdict."""

    uid: int
    config_path: str
    label: str
    owned: bool
    service: str  # running / stopped / unloaded / unknown
    port: str  # open / closed / unknown


def _identity_valid(uid, config_path):
    return (type(uid) is int and uid >= 0 and isinstance(config_path, str)
            and os.path.isabs(config_path) and os.path.normpath(config_path) == config_path
            and len(config_path) <= 1024 and "\x00" not in config_path)


def _valid(state):
    return (_identity_valid(state.uid, state.config_path) and type(state.enabled) is bool
            and type(state.attempts) is int and 0 <= state.attempts <= len(_BACKOFF_SECONDS)
            and type(state.last_attempt) in (float, int) and 0 <= state.last_attempt <= 1e12
            and type(state.not_before) in (float, int) and 0 <= state.not_before <= 1e12
            and 0 <= state.last_attempt <= state.not_before
            and state.not_before - state.last_attempt <= _BACKOFF_SECONDS[-1]
            and type(state.stable_since) in (float, int) and 0 <= state.stable_since <= 1e12
            and type(state.last_healthy) in (float, int) and 0 <= state.last_healthy <= 1e12
            # Version 1 receipts without last_healthy remain readable. They do
            # not prove an uninterrupted observation window.
            and (state.last_healthy == 0 or 0 < state.stable_since <= state.last_healthy)
            and (state.attempts != 0 or state.last_attempt == state.not_before == state.last_healthy == 0))


def desired_path(state_path):
    return Path(str(state_path) + ".xray-recovery.json")


def _same_file(a, b):
    return (a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns) == (
        b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns)


def _read_record(path):
    """Return exact valid state and inode, or fail closed. No following links."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                or before.st_nlink != 1 or before.st_mode & 0o077
                or not 0 < before.st_size <= _RECORD_MAX_BYTES):
            raise ValueError("invalid recovery state")
        raw = stream.read(_RECORD_MAX_BYTES + 1)
        after = os.fstat(stream.fileno())
        current = path.lstat()
        if (len(raw) != before.st_size or not _same_file(before, after)
                or not _same_file(before, current) or not stat.S_ISREG(current.st_mode)):
            raise ValueError("recovery state changed")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate recovery state key")
            result[key] = value
        return result
    record = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(record, dict):
        raise ValueError("invalid recovery state")
    version = record.pop("version", None)
    if type(version) is not int or version != _RECORD_VERSION:
        raise ValueError("invalid recovery state version")
    state = DesiredState(**record)
    if not _valid(state):
        raise ValueError("invalid recovery state fields")
    return state, current


def read_desired(path):
    try:
        return _read_record(Path(path))[0]
    except (OSError, ValueError, TypeError):
        return None


def _fsync_parent(path):
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_record(path, state, *, expected=_UNSPECIFIED):
    """Atomic mode-0600 state publication; refuse foreign/changed existing files.

    Caller holds the config flock. A crash before publication leaves the old
    desired state; a crash after a durable attempt receipt cannot erase backoff.
    """
    path = Path(path)
    if not _valid(state):
        return False
    try:
        try:
            old, before = _read_record(path)
        except FileNotFoundError:
            old, before = None, None
        if expected is not _UNSPECIFIED and old != expected:
            return False
        if old is not None and (old.uid, old.config_path) != (state.uid, state.config_path):
            return False
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as out:
            temporary = Path(out.name)
            try:
                json.dump({"version": _RECORD_VERSION, **asdict(state)}, out)
                out.flush()
                os.fsync(out.fileno())
            except BaseException:
                temporary.unlink(missing_ok=True)
                raise
        try:
            if before is None:
                os.link(temporary, path)  # cannot replace an unexpected new file
            else:
                current = path.lstat()
                if not stat.S_ISREG(current.st_mode) or not _same_file(before, current):
                    return False
                os.replace(temporary, path)
            _fsync_parent(path)
            return True
        finally:
            temporary.unlink(missing_ok=True)
    except (OSError, ValueError, TypeError):
        return False


def set_desired_locked(path, uid, config_path, enabled, *, ownership_confirmed=False):
    """Explicit CLI lifecycle operation, under the same Xray config lock.

    OFF must be recorded before Stop/uninstall effects. ON is only an explicit
    accepted lifecycle action backed by a verified owned target.
    """
    if enabled is True and ownership_confirmed is not True:
        return False
    if type(enabled) is not bool:
        return False
    return _write_record(path, DesiredState(uid, config_path, enabled))


def decide(state, observation, now):
    """Pure fail-closed start-only eligibility over exact local facts."""
    if state is None or not _valid(state):
        return "desired_unknown"
    if not state.enabled:
        return "desired_off"
    if (type(now) not in (int, float) or not 0 <= now <= 1e12
            or now < max(state.last_attempt, state.stable_since, state.last_healthy)):
        return "clock_unknown"
    if not isinstance(observation, Observation) or observation.owned is not True:
        return "ownership_unknown"
    if ((state.uid, state.config_path) != (observation.uid, observation.config_path)
            or observation.label not in _LABELS):
        return "ownership_unknown"
    if observation.service == "running":
        return "healthy"
    if observation.service not in ("stopped", "unloaded"):
        return "service_unknown"
    if observation.port != "closed":
        return "port_unconfirmed"
    if now < state.not_before:
        return "backoff"
    return "start"


def recovery_tick(path, config_path, *, lock, observe, start, clock):
    """One bounded attempt, serialized with routing and explicit desired changes.

    `lock` is the canonical nonblocking config lock. `observe` must establish
    exact owned launchd target and port state; `start` is an existing local,
    ordinary-user start-only adapter. Record intent durably before invoking it.
    """
    try:
        with lock(config_path):
            state = read_desired(path)
            if state is None or state.config_path != str(config_path):
                return "desired_unknown"
            if not state.enabled:
                return "desired_off"
            started = clock()
            observation = observe()
            now = clock()
            # Record successful observation completion, not the start of a
            # potentially slow probe. Refuse an invalid or backwards clock.
            if (type(started) not in (int, float) or not 0 <= started <= 1e12
                    or type(now) not in (int, float) or not started <= now <= 1e12):
                return "clock_unknown"
            result = decide(state, observation, now)
            if result == "healthy" and state.attempts:
                # Do not let a transient launchd running observation erase
                # crash-loop backoff. Require sustained observed health.
                if (not state.stable_since or not state.last_healthy
                        or now - state.last_healthy > _MAX_HEALTHY_GAP_SECONDS):
                    # Sleep, a missed/blocked tick, or a legacy receipt must
                    # begin a new window; endpoints alone do not prove health.
                    updated = replace(state, stable_since=now, last_healthy=now)
                elif now - state.stable_since >= _STABLE_SECONDS:
                    updated = replace(state, attempts=0, last_attempt=0, not_before=0,
                                      stable_since=0, last_healthy=0)
                else:
                    updated = replace(state, last_healthy=now)
                if not _write_record(path, updated, expected=state):
                    return "state_unavailable"
                return result
            if result != "start":
                if state.stable_since and result != "clock_unknown":
                    if not _write_record(path, replace(state, stable_since=0, last_healthy=0), expected=state):
                        return "state_unavailable"
                return result
            attempts = min(state.attempts + 1, len(_BACKOFF_SECONDS))
            next_state = replace(state, attempts=attempts, last_attempt=now,
                                 not_before=now + _BACKOFF_SECONDS[attempts - 1], stable_since=0, last_healthy=0)
            if not _write_record(path, next_state, expected=state):
                return "state_unavailable"
            # No stop/restart; a lost response leaves the durable cooldown.
            start(observation)
            return "start_attempted"
    except BlockingIOError:
        return "transaction_busy"
    except (OSError, ValueError, TypeError):
        return "recovery_unavailable"


@dataclass(frozen=True)
class LocalTarget:
    """Internal adapter seam; production uses only the existing InstallEnv."""
    uid: int
    config_path: str
    state_path: str
    prefix: str
    launchagents_dir: str
    port: int = 10808


def _bounded_owned_file(path, uid, limit):
    """Read only a regular, single-link, owner-controlled file; no raw output."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != uid or before.st_nlink != 1
                or before.st_mode & 0o022 or not 0 < before.st_size <= limit):
            raise ValueError("ownership unverified")
        raw = stream.read(limit + 1)
        if (len(raw) != before.st_size or not _same_file(before, os.fstat(stream.fileno()))
                or not _same_file(before, Path(path).lstat())):
            raise ValueError("ownership changed")
        return raw


def managed_xray_target(target):
    """Existing installation provenance plus current managed config marker.

    Absence of a brew user plist after an explicit brew stop does not erase
    independently proven Srouter ownership. Adopted/foreign config is refused.
    """
    if (not _identity_valid(target.uid, target.config_path) or target.uid <= 0
            or target.config_path != str(Path(target.prefix) / "etc/xray/config.json")):
        return False
    try:
        # Never log or retain the config body (contains credentials).
        state = json.loads(_bounded_owned_file(target.state_path, target.uid, 4 * 1024 * 1024))
        config = json.loads(_bounded_owned_file(target.config_path, target.uid, 4 * 1024 * 1024))
        entry = state["detected_environment"]["xray"]
        management = entry["management"]
        return (entry.get("config_path") == target.config_path
                and management.get("mode") == "managed" and management.get("managed") is True
                and config["srouter"]["marker"] == "srouter-managed")
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return False


def _brew_args(target):
    return [str(Path(target.prefix) / "opt/xray/bin/xray"), "run", "--config", target.config_path]


def _owned_brew_plist(target, label):
    """Return absent/owned/unknown. A brew symlink must stay under its prefix."""
    path = Path(target.launchagents_dir) / (label + ".plist")
    try:
        info = path.lstat()
        if info.st_uid != target.uid:
            return "unknown"
        if stat.S_ISLNK(info.st_mode):
            physical = path.resolve(strict=True)
            prefix = Path(target.prefix).resolve(strict=True)
            if not physical.is_relative_to(prefix / "Cellar/xray"):
                return "unknown"
        else:
            physical = path
        raw = _bounded_owned_file(physical, target.uid, 64 * 1024)
        data = plistlib.loads(raw)
        if not _same_file(info, path.lstat()):
            return "unknown"
        return ("owned" if data.get("Label") == label
                and data.get("ProgramArguments") == _brew_args(target) else "unknown")
    except FileNotFoundError:
        # Distinguish an absent plist from a broken symlink.
        return "absent" if not os.path.lexists(path) else "unknown"
    except (OSError, ValueError, TypeError, AttributeError, plistlib.InvalidFileException, RuntimeError):
        return "unknown"


def _launchd_service(result, target):
    """Strict positive state; never map arbitrary nonzero rc to absence."""
    if result.get("timeout"):
        return "unknown"
    rc, output = result.get("rc"), result.get("out") or ""
    if rc == 113 and "could not find service" in (result.get("err") or "").lower():
        return "unloaded"
    if rc != 0:
        return "unknown"
    # Loaded label alone is insufficient: verify actual launchd argv, not
    # merely a possibly replaced on-disk plist. Refuse ambiguous formats.
    program = re.search(r"^\s*program\s*=\s*(.*?)\s*$", output, re.MULTILINE)
    args = re.search(r"^\s*arguments\s*=\s*\{\s*\n(.*?)^\s*\}", output, re.MULTILINE | re.DOTALL)
    expected = _brew_args(target)
    if (program is None or program.group(1).strip() != expected[0] or args is None
            or [line.strip() for line in args.group(1).splitlines() if line.strip()] != expected):
        return "unknown"
    # First scalar field is the root job, not nested endpoint state.
    match = re.search(r"^\s*state\s*=\s*(.*?)\s*;?\s*$", output, re.MULTILINE)
    state = match.group(1) if match else None
    if state == "running":
        return "running"
    if state in ("exited", "not running", "stopped"):
        return "stopped"
    # waiting/exiting/spawn scheduled: launchd may already be starting it.
    return "unknown"


def local_port_state(port):
    """Only a loopback ECONNREFUSED proves the expected TCP listener closed."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.25)
        try:
            sock.connect(("127.0.0.1", port))
            return "open"
        except OSError as err:
            return "closed" if err.errno == errno.ECONNREFUSED else "unknown"


def observe_xray(target, *, runner, port_probe=local_port_state, ownership=managed_xray_target,
                 plist_probe=_owned_brew_plist):
    """One exact user-domain observation, no ambient network health or restart."""
    unknown = Observation(target.uid, target.config_path, "", False, "unknown", "unknown")
    if not ownership(target):
        return unknown
    observed = {}
    plists = {}
    for label in sorted(_LABELS):
        plists[label] = plist_probe(target, label)
        if plists[label] == "unknown":
            return unknown
        result = runner(["/bin/launchctl", "print", f"gui/{target.uid}/{label}"], 1)
        observed[label] = _launchd_service(result, target)
    if "unknown" in observed.values():
        return unknown
    registered = [label for label, status in observed.items() if status != "unloaded"]
    if len(registered) > 1:
        return unknown
    if registered:
        label = registered[0]
        if plists[label] != "owned" or any(plists[other] == "owned" for other in _LABELS if other != label):
            return unknown
        service = observed[label]
    else:
        present = [label for label, state in plists.items() if state == "owned"]
        if len(present) > 1:
            return unknown
        label = present[0] if present else "sh.brew.xray"
        service = "unloaded"
    port = "unknown" if service == "running" else port_probe(target.port)
    return Observation(target.uid, target.config_path, label, True, service, port)


def start_proven_xray(target, observation, *, runner):
    """Start only, never restart an existing process. No sudo or shell."""
    if (observation.owned is not True or observation.port != "closed"
            or observation.label not in _LABELS
            or (observation.uid, observation.config_path) != (target.uid, target.config_path)):
        raise ValueError("unconfirmed stopped service")
    if observation.service == "stopped":
        # No -k: if it became running since the read, do not stop it.
        return runner(["/bin/launchctl", "kickstart", f"gui/{target.uid}/{observation.label}"], 5)
    if observation.service == "unloaded":
        return runner([str(Path(target.prefix) / "bin/brew"), "services", "start", "xray"], 15)
    raise ValueError("unconfirmed stopped service")


def target_for_env(env):
    """Only the current ordinary-user Homebrew installation can be managed."""
    prefix = getattr(env, "prefix", None)
    if str(prefix) not in ("/opt/homebrew", "/usr/local"):
        return None
    # Incomplete/legacy environments cannot establish managed ownership.
    try:
        config_path = env.component_paths("xray")["config"]
        state_path = env.state_path
        launchagents_dir = env.launchagent_dir
    except (AttributeError, KeyError, TypeError, ValueError):
        return None
    if not all(isinstance(path, (str, Path)) and str(path)
               for path in (config_path, state_path, launchagents_dir)):
        return None
    return LocalTarget(os.getuid(), str(config_path), str(state_path), str(prefix),
                       str(launchagents_dir))


def set_env_desired(env, enabled):
    """Explicit lifecycle intent. Use the same lock as the recovery worker."""
    from local_state import _routing_config_lock
    target = target_for_env(env)
    state_path = getattr(env, "state_path", None)
    if not isinstance(state_path, (str, Path)) or not str(state_path):
        return False
    path = desired_path(state_path)
    if target is None:
        # Legacy unsupported installations have no managed recovery state.
        return enabled is False and not os.path.lexists(path)
    try:
        # No local managed stack and no recovery state: retain legacy Stop
        # without creating installation directories. Existing installations
        # always serialize explicit OFF, including a missing state record.
        if enabled is False and not Path(target.config_path).parent.is_dir() and not os.path.lexists(path):
            return True
        with _routing_config_lock(Path(target.config_path)):
            return set_desired_locked(path, target.uid, target.config_path, enabled,
                                      ownership_confirmed=managed_xray_target(target) if enabled else False)
    except (OSError, ValueError, TypeError):
        return False


def main():
    """Private periodic LaunchAgent entry point, not a public command."""
    import time
    from install_config import InstallEnv
    from local_state import _routing_config_lock
    from sys_probe import run
    env = InstallEnv.from_env()
    target = target_for_env(env)
    if target is None:
        return 0
    path = desired_path(env.state_path)
    # Skip before creating/opening the config lock when no active policy
    # exists (e.g. after explicit uninstall). The authoritative read is
    # repeated under the lock before any possible effect.
    initial = read_desired(path)
    if initial is None or not initial.enabled:
        return 0
    result = recovery_tick(path, Path(target.config_path),
                           lock=lambda path: _routing_config_lock(path, blocking=False),
                           observe=lambda: observe_xray(target, runner=run),
                           start=lambda observation: start_proven_xray(target, observation, runner=run),
                           clock=time.time)
    if result in ("start_attempted", "state_unavailable", "recovery_unavailable"):
        print("Xray recovery:", result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
