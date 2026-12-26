"""Read-only check for the Python selected for launchd, runnable on Apple 3.9."""
import sys


def check():
    if sys.version_info < (3, 11):
        return "Python %s: нужен Python 3.11+ (tomllib)" % sys.version.split()[0]
    try:
        import tomllib
        from flask import Flask
        tomllib.loads("enabled = true")
        Flask("srouter")
    except (ImportError, ValueError, OSError) as exc:
        return "flask/tomllib: %s" % exc
    return ""


if __name__ == "__main__":
    error = check()
    if error:
        sys.exit(error)
