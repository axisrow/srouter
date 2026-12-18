"""Сборка лабораторного приложения. По умолчанию ничего не подписывает и не устанавливает."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[1]))
from proxy_profiles import CATALOG_VERSION, ROLES  # noqa: E402
FILTER = "com.apple.developer.networking.networkextension"
INSTALL = "com.apple.developer.system-extension.install"


def run(cmd, timeout=180):
    return subprocess.run(cmd, check=True, timeout=timeout, stdout=subprocess.PIPE).stdout


def write_plist(path, data):
    path.write_bytes(plistlib.dumps(data))


def compile_catalog(cache):
    """Вшиваем проверенные роли в оба бинарника, без чтения пользовательского state."""
    data = json.dumps(ROLES, sort_keys=True).replace("{", "[").replace("}", "]")
    (cache / "Catalog.swift").write_text(
        f'let profileCatalog: [String: [String: String]] = {data}\n'
        f'let catalogVersion = "{CATALOG_VERSION}"\n'
    )


def test_rules(cache):
    out = cache / "rules-test"
    run(["/usr/bin/xcrun", "swiftc", "-parse-as-library", "-module-cache-path", str(cache),
         str(cache / "Catalog.swift"), str(ROOT / "Rules.swift"), str(ROOT / "FilterSetup.swift"),
         str(ROOT / "RulesTests.swift"), "-o", str(out)])
    print(run([str(out)]).decode().strip())


def make_bundle(bundle, identifier, binary, main, cache, service=None):
    contents = bundle / "Contents"
    macos = contents / "MacOS"
    macos.mkdir(parents=True)
    plist = {
        "CFBundleIdentifier": identifier, "CFBundleName": binary, "CFBundleExecutable": binary,
        "CFBundlePackageType": "SYSX" if service else "APPL",
        "CFBundleVersion": "1", "CFBundleShortVersionString": "0.1",
        "LSMinimumSystemVersion": "15.0",
    }
    if service:
        plist["NetworkExtension"] = {
            "NEMachServiceName": service,
            "NEProviderClasses": {"com.apple.networkextension.filter-data": "SrouterLabFilter"},
        }
    else:
        plist["NSSystemExtensionUsageDescription"] = "Фильтр тестового пользователя srouter в macOS VM."
        plist["LSUIElement"] = True
    write_plist(contents / "Info.plist", plist)
    sources = ["Rules.swift", "Identity.swift", main] + ([] if service else ["FilterSetup.swift"])
    if service:
        sources.append("Filter.swift")
    run(["/usr/bin/xcrun", "swiftc", "-swift-version", "5", "-parse-as-library",
         "-module-cache-path", str(cache), "-import-objc-header", str(ROOT / "Identity.h"),
         "-target", "arm64-apple-macosx15.0", "-lbsm", "-o", str(macos / binary),
         str(cache / "Catalog.swift"), *[str(ROOT / source) for source in sources]])


def signing_identity(selector):
    output = run(["/usr/bin/security", "find-identity", "-v", "-p", "codesigning"]).decode()
    entries = re.findall(r'(?m)^\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"(.+)"\s*$', output)
    matches = {fp.upper(): name for fp, name in entries
               if fp.lower() == selector.lower() or (selector.strip() and name.startswith(selector))}
    if len(matches) != 1:
        raise SystemExit("SIGN_IDENTITY: укажите одну доступную подпись по имени или отпечатку")
    fingerprint, name = matches.popitem()
    if name.startswith(("Apple Development:", "Mac Developer:")):
        return fingerprint, "content-filter-provider"
    if name.startswith("Developer ID Application:"):
        return fingerprint, "content-filter-provider-systemextension"
    raise SystemExit("SIGN_IDENTITY: требуется Apple Development или Developer ID Application")


def signing_inputs(identifier, is_filter, team, cache, fingerprint, capability):
    name = "FILTER_PROFILE" if is_filter else "APP_PROFILE"
    # В пакет попадут именно те байты, которые проверены перед сборкой.
    profile = cache / name
    try:
        profile.write_bytes(Path(os.environ[name]).read_bytes())
        meta = plistlib.loads(run(["/usr/bin/security", "cms", "-D", "-i", str(profile)]))
    except (OSError, ValueError, plistlib.InvalidFileException, subprocess.SubprocessError) as exc:
        raise SystemExit(f"{name}: не удалось прочитать профиль") from exc
    if not isinstance(meta, dict) or not isinstance(meta.get("Entitlements"), dict):
        raise SystemExit(f"{name}: некорректный профиль")
    ent = meta["Entitlements"]
    appid = team + "." + identifier
    teams = meta.get("TeamIdentifier")
    if (ent.get("com.apple.application-identifier") != appid or not isinstance(teams, list)
            or team not in teams or ent.get("com.apple.developer.team-identifier", team) != team):
        raise SystemExit(f"{name}: другой Team ID или bundle ID")
    expiry = meta.get("ExpirationDate")
    if not isinstance(expiry, datetime) or expiry <= datetime.now(timezone.utc).replace(tzinfo=None):
        raise SystemExit(f"{name}: профиль просрочен или нет даты окончания")
    certs = meta.get("DeveloperCertificates")
    # SHA-1 здесь только идентификатор сертификата в выводе security find-identity.
    if not isinstance(certs, list) or not any(isinstance(c, bytes) and
                                             hashlib.sha1(c).hexdigest().upper() == fingerprint for c in certs):
        raise SystemExit(f"{name}: выбранного сертификата нет в профиле")
    if (not isinstance(ent.get(FILTER), list) or capability not in ent[FILTER]
            or (not is_filter and ent.get(INSTALL) is not True)):
        raise SystemExit(f"{name}: отсутствует разрешение на системный фильтр")
    needed = {"com.apple.application-identifier": appid, "com.apple.developer.team-identifier": team,
              FILTER: [capability]}
    if not is_filter:
        needed[INSTALL] = True
    path = cache / (identifier + ".entitlements")
    write_plist(path, needed)
    return profile, path


def sign(bundle, fingerprint, profile, path):
    (bundle / "Contents/embedded.provisionprofile").write_bytes(profile.read_bytes())
    run(["/usr/bin/codesign", "--force", "--options", "runtime", "--sign", fingerprint,
         "--entitlements", str(path), str(bundle)])
    run(["/usr/bin/codesign", "--verify", "--strict", str(bundle)])


def prepare_signing(identifier, ext_id, team, cache):
    if not re.fullmatch("[A-Z0-9]{10}", team) or not all(
            os.environ.get(k) for k in ("SIGN_IDENTITY", "APP_PROFILE", "FILTER_PROFILE")):
        raise SystemExit("Требуются TEAM_ID, SIGN_IDENTITY, APP_PROFILE и FILTER_PROFILE")
    fingerprint, capability = signing_identity(os.environ["SIGN_IDENTITY"])
    app_inputs = signing_inputs(identifier, False, team, cache, fingerprint, capability)
    ext_inputs = signing_inputs(ext_id, True, team, cache, fingerprint, capability)
    return fingerprint, app_inputs, ext_inputs


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path)
    parser.add_argument("--test", action="store_true", help="Проверить нативные правила без установки")
    parser.add_argument("--sign", action="store_true")
    parser.add_argument("--check-signing", action="store_true", help="Проверить пару профилей без сборки и подписи")
    args = parser.parse_args()
    if args.check_signing and (args.out or args.sign or args.test):
        parser.error("--check-signing выполняется отдельно")
    if not args.check_signing and not args.out and (not args.test or args.sign):
        parser.error("Укажите --out для сборки или --test для проверки")
    if args.test:
        with tempfile.TemporaryDirectory() as td:
            compile_catalog(Path(td))
            test_rules(Path(td))
        if not args.out:
            return
    team = os.environ.get("TEAM_ID", "UNSIGNED")
    identifier = os.environ.get("LAB_BUNDLE_ID", "org.srouter.PolicyLab")
    if not re.fullmatch(r"[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+", identifier):
        raise SystemExit("Некорректный bundle ID")
    ext_id = identifier + ".filter"
    with tempfile.TemporaryDirectory() as td:
        cache = Path(td)
        prepared = prepare_signing(identifier, ext_id, team, cache) if args.sign or args.check_signing else None
        if args.check_signing:
            print("В обоих профилях найдены выбранный сертификат и права фильтра.")
            return
        app = args.out.resolve() / "SrouterLab.app"
        ext = app / "Contents/Library/SystemExtensions" / (ext_id + ".systemextension")
        if app.exists():
            raise SystemExit("Укажите пустой каталог сборки")
        compile_catalog(cache)
        make_bundle(app, identifier, "SrouterLab", "Controller.swift", cache)
        make_bundle(ext, ext_id, "SrouterLabFilter", "ExtensionMain.swift", cache, team + "." + ext_id)
        if prepared:
            fingerprint, app_inputs, ext_inputs = prepared
            sign(ext, fingerprint, *ext_inputs)
            sign(app, fingerprint, *app_inputs)
    print(app, "signed" if args.sign else "build-only")


if __name__ == "__main__":
    main()
