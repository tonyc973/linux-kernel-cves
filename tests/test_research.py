import json
from types import SimpleNamespace

import research


def call(name, **args):
    return SimpleNamespace(function=SimpleNamespace(name=name, arguments=json.dumps(args)))


def test_tools_refuse_bad_input(monkeypatch):
    monkeypatch.setattr(research, "fetch", lambda url, limit: (_ for _ in ()).throw(AssertionError(url)))
    assert research.fix_commit("main; rm -rf /").startswith("error")
    assert research.kernel_source("../etc/passwd", "abc1234", "x").startswith("error")
    assert research.kernel_source("net/a.c", "abc1234", "(").startswith("error: bad pattern")
    assert research.run_tool(call("nope"), "CVE-1").startswith("error")


def test_kernel_source_returns_matches_with_context(monkeypatch):
    monkeypatch.setattr(research, "CONTEXT_LINES", 1)
    monkeypatch.setattr(research, "fetch", lambda url, limit: "a\nb\nif (!capable(CAP_SYS_ADMIN))\nc\nd\ne")
    out = research.kernel_source("net/a.c", "v6.1", r"capable\(")
    assert out == "2: b\n3: if (!capable(CAP_SYS_ADMIN))\n4: c"


def test_a_failing_tool_goes_back_as_text(monkeypatch):
    monkeypatch.setattr(research, "fetch", lambda url, limit: '{"vulnerabilities": [{"cve": {"metrics": '
                        '{"x": [{"source": "nvd", "other": 1}]}}}]}')
    monkeypatch.setattr(research, "NVD_GAP", 0)
    assert json.loads(research.run_tool(call("nvd_entry"), "CVE-1")) == {"cvss": [], "cwes": []}


def test_first_json_finds_the_object_in_a_reply():
    assert research.first_json('Here:\n```json\n{"a": 1}\n```') == '{"a": 1}'
    assert research.first_json(None) == ""
