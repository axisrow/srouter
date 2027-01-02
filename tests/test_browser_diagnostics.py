import json

import pytest

import browser_diagnostics as browsers
import srouter


@pytest.fixture
def snapshot(monkeypatch):
    def run(cmd, timeout):
        output = {
            "/usr/sbin/scutil": "<dictionary> {\n SOCKSEnable : 1\n SOCKSProxy : 127.0.0.1\n SOCKSPort : 10808\n}",
            "/bin/ps": ("10 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n"
                        "20 /System/Library/XPCServices/com.apple.WebKit.Networking\n"
                        "30 /Applications/ChatGPT.app/Contents/MacOS/ChatGPT"),
            "/usr/sbin/lsof": ("Chrome 10 user TCP 127.0.0.1:5000->127.0.0.1:10808 (ESTABLISHED)\n"
                               "WebKit 20 user TCP [::1]:5001->[::1]:10808 (ESTABLISHED)\n"
                               "WebKit 20 user TCP [::1]:5002->[2001:db8::1]:443 (SYN_SENT)\n"
                               "ChatGPT 30 user TCP 127.0.0.1:5003->127.0.0.1:10808 (ESTABLISHED)"),
        }
        return dict(rc=0, out=output[cmd[0]])

    monkeypatch.setattr(browsers.sys_probe, "run", run)


def test_same_socks_different_playback(snapshot, tmp_path, capsys):
    data = tmp_path / "measurements.json"
    page = dict(homepage="reachable", player="initialized")
    data.write_text(json.dumps({"chromium": dict(page, page_ms=220, seconds=[0, 5, 10]),
                                "webkit": dict(page, page_ms=920, seconds=[0, 2, 2], dns="system")}))
    assert srouter.main(["doctor", "--browsers", str(data)]) == 0
    out = capsys.readouterr().out
    assert "2001:" not in out
    report = json.loads(out)
    assert report["effective_proxy"]["socks"] is True
    assert report["effective_proxy"]["socks_xray"] is True
    assert report["sockets"]["chromium"] == {"xray/ESTABLISHED": 1}
    assert report["sockets"]["webkit"] == {"xray/ESTABLISHED": 1, "direct/SYN_SENT": 1}
    rows = report["browser_observations"]
    assert rows["chromium"]["playback"] == "advancing"
    assert rows["webkit"]["playback"] == "stalled"
    assert rows["webkit"]["page_ms"] == 920 and rows["webkit"]["dns"] == "system"


def test_socket_alone_is_not_playback(snapshot, capsys):
    assert srouter.main(["doctor", "--browsers"]) == 0
    for row in json.loads(capsys.readouterr().out)["browser_observations"].values():
        assert row["homepage"] == row["player"] == row["playback"] == row["dns"] == "unknown"


@pytest.mark.parametrize("data", [
    {"homepage": "reachable"}, {"player": "initialized", "seconds": [0, 5]},
    {"player": "failed", "seconds": [1, 2, 3]}, {"player": "initialized", "seconds": [5, 1, 4]},
])
def test_unverified_playback(data):
    assert browsers._media(data)["playback"] == "unknown"


@pytest.mark.parametrize("seconds", [[True, 1, 2], [-1, 2, 3], [0, 1, float("inf")], "012"])
def test_invalid_samples_rejected(tmp_path, seconds):
    data = tmp_path / "bad.json"
    data.write_text(json.dumps({"webkit": {"seconds": seconds}}))
    assert srouter.main(["doctor", "--browsers", str(data)]) == 2


def test_unavailable_tools_do_not_imply_disabled_proxy(monkeypatch, capsys):
    monkeypatch.setattr(browsers.sys_probe, "run", lambda *a, **kw: dict(rc=None, out=""))
    assert srouter.main(["doctor", "--browsers"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["effective_proxy"]["socks"] is None
    assert report["socket_snapshot"] == "unknown"
    assert report["sockets"]["webkit"] is None


def test_partial_socket_data_and_missing_effective_socks(snapshot, monkeypatch, capsys):
    original = browsers.sys_probe.run

    def partial(cmd, timeout):
        if cmd[0] == "/usr/sbin/scutil":
            return dict(rc=0, out="<dictionary> {\n FTPPassive : 1\n}")
        result = original(cmd, timeout)
        if cmd[0] == "/usr/sbin/lsof":
            result["rc"] = 1
        return result

    monkeypatch.setattr(browsers.sys_probe, "run", partial)
    assert srouter.main(["doctor", "--browsers"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["effective_proxy"]["socks_xray"] is False
    assert report["socket_snapshot"] == "partial"
    assert report["sockets"]["chromium"] == {"xray/ESTABLISHED": 1}
    assert report["browser_observations"]["chromium"]["playback"] == "unknown"
