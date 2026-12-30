"""Проверка двух профилей PolicyLab без доступа к Связке ключей и реальной подписи."""
from datetime import datetime
import hashlib
from pathlib import Path
import plistlib
import sys

import pytest

from macos.PolicyLab import build


APP = "org.example.Lab"
TEAM = "EXAMPLE123"
DEV = "Apple Development: Test"
DIST = "Developer ID Application: Test"
PROVIDER = "content-filter-provider"
CERT = b"fixture-certificate"
FINGERPRINT = hashlib.sha1(CERT).hexdigest().upper()


def profile(identifier, capability, install=False):
    return {
        "TeamIdentifier": [TEAM],
        "DeveloperCertificates": [CERT],
        "ExpirationDate": datetime(2099, 1, 1),
        "Entitlements": {"com.apple.application-identifier": TEAM + "." + identifier,
                         build.FILTER: [capability], build.INSTALL: install},
    }


def setup_signing(tmp_path, monkeypatch, identity=DEV, capability=PROVIDER):
    monkeypatch.setenv("LAB_BUNDLE_ID", APP)
    monkeypatch.setenv("TEAM_ID", TEAM)
    monkeypatch.setenv("SIGN_IDENTITY", identity)
    for name, suffix in (("APP_PROFILE", ""), ("FILTER_PROFILE", ".filter")):
        path = tmp_path / name
        path.write_bytes(plistlib.dumps(profile(APP + suffix, capability, not suffix)))
        monkeypatch.setenv(name, str(path))

    signed = []

    def fake_run(cmd, timeout=180):
        if cmd[:2] == ["/usr/bin/security", "find-identity"]:
            return f'  1) {FINGERPRINT} "{identity}"\n'.encode()
        if cmd[:2] == ["/usr/bin/security", "cms"]:
            return Path(cmd[cmd.index("-i") + 1]).read_bytes()
        if cmd[0] == "/usr/bin/codesign":
            if "--sign" in cmd:
                ent = plistlib.loads(Path(cmd[cmd.index("--entitlements") + 1]).read_bytes())
                signed.append((Path(cmd[-1]).suffix, ent, cmd[cmd.index("--sign") + 1]))
            return b""
        assert cmd[:2] == ["/usr/bin/xcrun", "swiftc"]
        return b""

    monkeypatch.setattr(build, "run", fake_run)
    monkeypatch.setattr(sys, "argv", ["build.py", "--sign", "--out", str(tmp_path / "out")])
    return signed


@pytest.mark.parametrize("identity,capability", [(DEV, PROVIDER), (DIST, PROVIDER + "-systemextension")])
def test_sign_filter_then_app_with_matching_entitlements(tmp_path, monkeypatch, identity, capability):
    signed = setup_signing(tmp_path, monkeypatch, identity, capability)
    build.main()
    assert [ext for ext, _, _ in signed] == [".systemextension", ".app"]
    for ext, ent, fingerprint in signed:
        assert fingerprint == FINGERPRINT
        assert ent[build.FILTER] == [capability]
        assert (build.INSTALL in ent) == (ext == ".app")


@pytest.mark.parametrize("bad", ["wrong-id", "wrong-team", "expired", "other-cert", "missing-install",
                                 "wrong-provider", "malformed-list"])
def test_invalid_app_prevents_even_filter_signing(tmp_path, monkeypatch, bad):
    signed = setup_signing(tmp_path, monkeypatch)
    path = tmp_path / "APP_PROFILE"
    data = plistlib.loads(path.read_bytes())
    ent = data["Entitlements"]
    if bad == "wrong-id":
        ent["com.apple.application-identifier"] += ".wrong"
    elif bad == "wrong-team":
        data["TeamIdentifier"] = ["OTHER12345"]
    elif bad == "expired":
        data["ExpirationDate"] = datetime(2000, 1, 1)
    elif bad == "other-cert":
        data["DeveloperCertificates"] = [b"unrelated"]
    elif bad == "missing-install":
        ent[build.INSTALL] = False
    elif bad == "wrong-provider":
        ent[build.FILTER] = [PROVIDER + "-systemextension"]
    else:
        ent[build.FILTER] = PROVIDER
    path.write_bytes(plistlib.dumps(data))
    with pytest.raises(SystemExit, match="APP_PROFILE"):
        build.main()
    assert not signed and not (tmp_path / "out").exists()


def test_check_signing_only_validates_and_accepts_fingerprint(tmp_path, monkeypatch):
    signed = setup_signing(tmp_path, monkeypatch)
    monkeypatch.setenv("SIGN_IDENTITY", FINGERPRINT.lower())
    monkeypatch.setattr(sys, "argv", ["build.py", "--check-signing"])
    build.main()
    assert not signed and not (tmp_path / "out").exists()


def test_mixed_profiles_are_rejected_before_compilation(tmp_path, monkeypatch):
    signed = setup_signing(tmp_path, monkeypatch)
    path = tmp_path / "FILTER_PROFILE"
    path.write_bytes(plistlib.dumps(profile(APP + ".filter", PROVIDER + "-systemextension")))
    with pytest.raises(SystemExit, match="FILTER_PROFILE"):
        build.main()
    assert not signed and not (tmp_path / "out").exists()


def test_unusable_or_ambiguous_identity_rejected(monkeypatch):
    second = "F" * 40
    names = f'1) {FINGERPRINT} "{DEV}"\n2) {second} "{DEV} 2"\n'
    monkeypatch.setattr(build, "run", lambda cmd: names.encode())
    for selector in ("-", "unknown", "Apple Development:", DEV):
        with pytest.raises(SystemExit, match="SIGN_IDENTITY"):
            build.signing_identity(selector)


def test_preflight_cannot_produce_a_bundle(tmp_path, monkeypatch):
    signed = setup_signing(tmp_path, monkeypatch)
    monkeypatch.setattr(sys, "argv", [*sys.argv, "--check-signing"])
    with pytest.raises(SystemExit) as exc:
        build.main()
    assert exc.value.code == 2 and not signed and not (tmp_path / "out").exists()
