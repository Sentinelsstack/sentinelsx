"""Tests for Phase 4: resume tokens, HTTP/SOCKS proxy support."""

from __future__ import annotations

import json
from typing import Any

import pytest
import requests

import sentinelsx.core.resume as resume
from sentinelsx.core.http_proxy import apply_to, get_proxy, proxies, set_proxy
from sentinelsx.modules.network import NetworkScanner


@pytest.fixture()
def store(tmp_path, monkeypatch):
    """Redirect the resume-token store into a temp directory."""
    path = tmp_path / "resumes"
    path.mkdir()
    monkeypatch.setattr(resume, "_store_dir", lambda: path)
    return path


# -- resume token store ------------------------------------------------------------


def test_start_save_load_roundtrip(store) -> None:
    state = resume.start("127.0.0.1", "80,443,8000", "connect", chunk_size=2)
    loaded = resume.load(state.token)
    assert loaded.target == "127.0.0.1"
    assert loaded.ports == "80,443,8000"
    assert loaded.chunk_size == 2
    assert (store / f"{state.token}.json").exists()


def test_find_latest_matches_target_only(store) -> None:
    a = resume.start("10.0.0.1", "1-100", "connect")
    b = resume.start("10.0.0.2", "1-100", "connect")
    assert resume.find_latest("10.0.0.2") == b.token
    resume.save(a)  # touch A -> newest
    assert resume.find_latest("10.0.0.1") == a.token
    assert resume.find_latest("no-such-target") is None


def test_chunk_ports_helper() -> None:
    chunks = resume.chunk_ports("1-7", 3)
    assert chunks == [(1, 2, 3), (4, 5, 6), (7,)]


def test_next_chunk_skips_completed(store) -> None:
    state = resume.start("127.0.0.1", "80,443,8000,9000", "connect", chunk_size=2)
    chunks = resume.next_chunk(state, {80, 443})
    assert chunks == [(8000, 9000)]


# -- scanner resume integration (mocked transport) ----------------------------------


@pytest.fixture(autouse=True)
def clean_proxy():
    """Never leak proxy module state between tests."""
    yield
    set_proxy(None)


class _FakeRaw:
    """Replaces the native scanner's scan() to avoid real sockets."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def __call__(self, target: str, ports: str, **kw: Any) -> dict:
        self.calls.append(ports)
        return {
            "target": target,
            "scan_type": kw.get("scan_type", "connect"),
            "ports": [
                {"port": int(p), "state": "closed", "service": "", "banner": ""}
                for p in ports.split(",")
            ],
        }


def test_scan_resumed_only_scans_remaining(store, monkeypatch) -> None:
    state = resume.start("127.0.0.1", "80,443,8000,9000", "connect", chunk_size=2)
    state.completed = [80, 443]
    resume.save(state)

    fake = _FakeRaw()
    monkeypatch.setattr("sentinelsx.modules.network._raw_scan", fake)

    scanner = NetworkScanner(persist=False)
    raw = scanner.scan(
        "127.0.0.1",
        ports="80,443,8000,9000",
        resume=state.token,
        chunk_size=2,
    )

    assert fake.calls == ["8000,9000"]  # completed chunk skipped
    assert [p["port"] for p in raw.raw["ports"]] == [8000, 9000]
    assert raw.raw["resumed"]["token"] == state.token
    assert raw.raw["resumed"]["freshly_scanned"] == 2
    assert not (store / f"{state.token}.json").exists()  # finished -> cleaned up


def test_scan_interrupt_keeps_checkpoint(store, monkeypatch) -> None:
    state = resume.start("127.0.0.1", "80,443,8000,9000", "connect", chunk_size=2)

    fake = _FakeRaw()
    original = fake.__call__

    def interrupter(target, ports, **kw):
        result = original(target, ports, **kw)
        if ports == "8000,9000":  # second chunk
            raise KeyboardInterrupt
        return result

    monkeypatch.setattr(
        "sentinelsx.modules.network._raw_scan", interrupter, raising=True
    )
    monkeypatch.setattr(resume, "load", lambda token: state)

    scanner = NetworkScanner(persist=False)
    with pytest.raises(KeyboardInterrupt):
        scanner.scan(
            "127.0.0.1", ports="80,443,8000,9000", resume=state.token, chunk_size=2
        )

    saved = json.loads((store / f"{state.token}.json").read_text(encoding="utf-8"))
    assert saved["completed"] == [80, 443]  # first chunk persisted
    assert resume.load(state.token).completed == [80, 443]


def test_scan_resume_latest(store, monkeypatch) -> None:
    state = resume.start("127.0.0.1", "80,443", "connect", chunk_size=2)
    fake = _FakeRaw()
    monkeypatch.setattr("sentinelsx.modules.network._raw_scan", fake)
    NetworkScanner(persist=False).scan(
        "127.0.0.1", ports="80,443", resume="latest", chunk_size=2
    )
    assert fake.calls == ["80,443"]
    assert not (store / f"{state.token}.json").exists()


def test_scan_resume_rejects_nmap(store) -> None:
    scanner = NetworkScanner(persist=False)
    with pytest.raises(ValueError, match="built-in"):
        scanner.scan("127.0.0.1", ports="80", use_nmap=True, resume="latest")


def test_scan_resume_mismatched_target(store) -> None:
    state = resume.start("127.0.0.1", "80", "connect", chunk_size=2)
    scanner = NetworkScanner(persist=False)
    with pytest.raises(ValueError, match="is for target"):
        scanner.scan("10.0.0.9", ports="80", resume=state.token, chunk_size=2)


# -- proxy configuration -------------------------------------------------------------


def test_proxy_validation() -> None:
    set_proxy(None)
    assert get_proxy() is None
    assert proxies() is None

    with pytest.raises(ValueError, match="scheme and host"):
        set_proxy("not-a-proxy")
    with pytest.raises(ValueError, match="unsupported proxy scheme"):
        set_proxy("gopher://proxy:70")
    with pytest.raises(ValueError, match="PySocks"):
        set_proxy("socks5://127.0.0.1:1080")  # pysocks not installed here

    set_proxy("HTTP://Proxy.local:8080")  # scheme normalised
    assert get_proxy() == "http://Proxy.local:8080"
    assert proxies() == {"http": "http://Proxy.local:8080", "https": "http://Proxy.local:8080"}

    set_proxy("")
    assert get_proxy() is None


def test_apply_to_session() -> None:
    set_proxy("http://proxy:8080")
    session = requests.Session()
    session.proxies["leftover"] = "stale"  # must be cleared
    apply_to(session)
    assert dict(session.proxies) == {"http": "http://proxy:8080", "https": "http://proxy:8080"}
    set_proxy(None)
    apply_to(session)
    assert not session.proxies


def test_recon_subdomains_requests_pass_proxies(monkeypatch) -> None:
    """The proxy mapping is handed down to direct requests calls."""
    import sentinelsx.modules.recon.subdomains as subs

    set_proxy("http://proxy:8080")
    captured: dict[str, Any] = {}

    def fake_get(url, **kw):
        captured.update(kw)

        class R:
            status_code = 200

            def raise_for_status(self) -> None:
                pass

            text = ""

            def json(self):  # noqa: ANN002
                return []

        return R()

    monkeypatch.setattr(subs.requests, "get", fake_get)
    subs._from_hackertarget("example.com", 3)
    assert captured["proxies"] == proxies()
    set_proxy(None)


def test_webapp_session_proxy_applied() -> None:
    """The shared crawl session picks up (and clears) the proxy."""
    from sentinelsx.modules.web import crawler

    set_proxy("http://proxy:9999")
    apply_to(crawler.SESSION)
    assert crawler.SESSION.proxies["https"] == "http://proxy:9999"
    set_proxy(None)
    apply_to(crawler.SESSION)
    assert not crawler.SESSION.proxies
