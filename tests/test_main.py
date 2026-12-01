"""``python -m promptguard verify``: the exit code is the answer."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import httpx
import pytest

from promptguard import PromptGuard, __main__ as cli
from tests.mock_api import BASE_URL, KEY


@pytest.fixture
def api(monkeypatch):
    """Answer the client ``verify()`` builds for itself."""
    answers = {
        "/api/v1/proxy/security/scan": httpx.Response(200, json={"blocked": True}),
        "/api/v1/proxy/security/redact": httpx.Response(200, json={"piiFound": ["email"]}),
    }
    init = PromptGuard.__init__

    def mocked(self, *args, **kwargs):
        init(self, *args, **kwargs)
        self._http._mounts = {}
        self._http._transport = httpx.MockTransport(lambda r: answers[r.url.path])

    monkeypatch.setattr(PromptGuard, "__init__", mocked)
    monkeypatch.setenv("PROMPTGUARD_API_KEY", KEY)
    monkeypatch.setenv("PROMPTGUARD_BASE_URL", BASE_URL)
    return answers


def test_json_is_the_whole_of_stdout_and_exits_0(api, capsys):
    assert cli.main(["verify", "--json"]) == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    assert report["ok"] is True
    assert {c["name"] for c in report["checks"]} >= {"connectivity", "authentication"}
    assert KEY not in out


def test_a_failed_check_exits_1(api, capsys):
    api["/api/v1/proxy/security/scan"] = httpx.Response(
        401, json={"error": {"code": "invalid_api_key", "message": "No."}}
    )
    assert cli.main(["verify", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False


def test_a_missing_key_exits_1_and_is_still_json(api, capsys, monkeypatch):
    monkeypatch.delenv("PROMPTGUARD_API_KEY")
    assert cli.main(["verify", "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is False
    assert "PROMPTGUARD_API_KEY" in report["error"]


def test_without_json_it_is_one_line_per_check(api, capsys):
    assert cli.main(["verify"]) == 0
    assert "pass  authentication: API key accepted\n" in capsys.readouterr().out


def test_a_missing_key_without_json_is_on_stderr(api, capsys, monkeypatch):
    monkeypatch.delenv("PROMPTGUARD_API_KEY")
    assert cli.main(["verify"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "PROMPTGUARD_API_KEY" in captured.err


def test_python_dash_m_runs_it():
    env = {k: v for k, v in os.environ.items() if not k.startswith("PROMPTGUARD_")}
    done = subprocess.run(
        [sys.executable, "-m", "promptguard", "verify", "--json"],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 1
    assert json.loads(done.stdout)["ok"] is False
