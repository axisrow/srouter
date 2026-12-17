"""Сборка лабораторного приложения. По умолчанию ничего не подписывает и не устанавливает."""
import argparse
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


def sign(bundle, identifier, is_filter, team, cache):
    name = "FILTER_PROFILE" if is_filter else "APP_PROFILE"
    profile = Path(os.environ[name])
    meta = plistlib.loads(run(["/usr/bin/security", "cms", "-D", "-i", str(profile)]))
    ent = meta["Entitlements"]
    appid = team + "." + identifier
    if ent.get("com.apple.application-identifier") != appid or team not in meta["TeamIdentifier"]:
        raise SystemExit(f"{name}: другой Team ID или bundle ID")
    capability = "content-filter-provider-systemextension"
    if capability not in ent.get(FILTER, []) or (not is_filter and not ent.get(INSTALL)):
        raise SystemExit(f"{name}: отсутствует разрешение на системный фильтр")
    needed = {"com.apple.application-identifier": appid, "com.apple.developer.team-identifier": team,
              FILTER: [capability]}
    if not is_filter:
        needed[INSTALL] = True
    path = cache / (identifier + ".entitlements")
    write_plist(path, needed)
    (bundle / "Contents/embedded.provisionprofile").write_bytes(profile.read_bytes())
    run(["/usr/bin/codesign", "--force", "--options", "runtime", "--sign", os.environ["SIGN_IDENTITY"],
         "--entitlements", str(path), str(bundle)])
    run(["/usr/bin/codesign", "--verify", "--strict", str(bundle)])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path)
    parser.add_argument("--test", action="store_true", help="Проверить нативные правила без установки")
    parser.add_argument("--sign", action="store_true")
    args = parser.parse_args()
    if not args.out and (not args.test or args.sign):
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
    if args.sign and (not re.fullmatch("[A-Z0-9]{10}", team) or
                      not all(os.environ.get(k) for k in ("SIGN_IDENTITY", "APP_PROFILE", "FILTER_PROFILE"))):
        raise SystemExit("Требуются TEAM_ID, SIGN_IDENTITY, APP_PROFILE и FILTER_PROFILE")
    ext_id = identifier + ".filter"
    app = args.out.resolve() / "SrouterLab.app"
    ext = app / "Contents/Library/SystemExtensions" / (ext_id + ".systemextension")
    if app.exists():
        raise SystemExit("Укажите пустой каталог сборки")
    with tempfile.TemporaryDirectory() as td:
        cache = Path(td)
        compile_catalog(cache)
        make_bundle(app, identifier, "SrouterLab", "Controller.swift", cache)
        make_bundle(ext, ext_id, "SrouterLabFilter", "ExtensionMain.swift", cache, team + "." + ext_id)
        if args.sign:
            sign(ext, ext_id, True, team, cache)
            sign(app, identifier, False, team, cache)
    print(app, "signed" if args.sign else "build-only")


if __name__ == "__main__":
    main()
