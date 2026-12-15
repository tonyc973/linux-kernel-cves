import json

from openai import pydantic_function_tool

import agent


def cve(id, published, description, bug_type=None, attacker=None, impact=None, exploitation=None, cvss=None):
    return {"id": id, "published": published, "source": "kernel.org", "title": description, "subsystem": None,
            "description": description, "cwes": [], "cvss": cvss or {}, "exploitation": exploitation,
            "fix_commits": ["abc123"], "bug_type": bug_type, "attacker": attacker, "impact": impact}


CVES = [
    cve("CVE-2024-0001", "2024-03-01", "wifi: use-after-free in rx", "use-after-free", "remote", "memory-corruption",
        "active", {"NVD": 7.8}),
    cve("CVE-2025-0002", "2025-05-01", "WiFi: NULL deref on resume", "null-pointer", "unclear", "denial-of-service",
        "none", {"NVD": 5.5, "kernel.org": 9.8}),
    cve("CVE-2025-0003", "2025-06-01", "ext4: leak in mount", "memory-leak", "local-privileged",
        "denial-of-service"),
]
NO_FILTERS = dict(text=None, bug_type=None, attacker=None, impact=None, year=None, exploited=None, max_nvd_cvss=None,
                  count_by=None, limit=10)


def search(**filters):
    return agent.search_cves(CVES, **{**NO_FILTERS, **filters})


def ids(result):
    return [c["id"] for c in result["shown"]]


def test_search_filters():
    assert ids(search()) == ["CVE-2025-0003", "CVE-2025-0002", "CVE-2024-0001"]  # no filter: all, newest first
    assert ids(search(text="wifi")) == ["CVE-2025-0002", "CVE-2024-0001"]        # case does not matter
    assert ids(search(text="wifi", attacker="remote")) == ["CVE-2024-0001"]      # filters are combined
    assert ids(search(impact="denial-of-service", year=2025)) == ["CVE-2025-0003", "CVE-2025-0002"]
    assert ids(search(exploited=True)) == ["CVE-2024-0001"]
    assert ids(search(exploited=False)) == ["CVE-2025-0002"]                     # no CISA verdict: not counted
    assert ids(search(max_nvd_cvss=5.5)) == ["CVE-2025-0002"]                    # no NVD score: not counted


def test_search_counts_and_limit():
    result = search(count_by="year", limit=0)
    assert result["total"] == 3 and result["shown"] == []
    assert result["counts"] == [("2025", 2), ("2024", 1)]
    assert search(limit=1)["total"] == 3                                         # total counts all, not just shown
    assert search(count_by="subsystem")["counts"] == []                          # unknown values are not counted


def test_get_cve():
    assert agent.get_cve(CVES, " cve-2024-0001 ")["fix_commits"] == ["https://git.kernel.org/stable/c/abc123"]
    assert "error" in agent.get_cve(CVES, "CVE-1999-0000")


def test_tools_run_from_the_json_the_llm_sends():
    arguments = json.dumps({**NO_FILTERS, "bug_type": "memory-leak", "why": "find leaks"})
    assert ids(agent.run_tool(CVES, "search_cves", arguments)) == ["CVE-2025-0003"]
    assert agent.run_tool(CVES, "get_cve", '{"why": "details", "id": "CVE-2025-0002"}')["id"] == "CVE-2025-0002"


def test_tool_schemas_are_accepted_by_openai():
    for name, (schema, _) in agent.TOOLS.items():
        assert pydantic_function_tool(schema, name=name)["function"]["strict"] is True


def test_ask_yields_every_step_in_order():
    """A fake OpenAI client: first it asks for one tool, then it answers. No API call, no cost."""
    from types import SimpleNamespace as Obj

    call = Obj(id="call_1", function=Obj(name="get_cve", arguments='{"why": "I will look it up.", "id": "CVE-2024-0001"}'))
    replies = iter([Obj(tool_calls=[call], content=None), Obj(tool_calls=None, content="It is a wifi bug.")])
    create = lambda **request: Obj(choices=[Obj(message=next(replies))])
    client = Obj(chat=Obj(completions=Obj(create=create)))

    events = list(agent.ask(client, CVES, "What is CVE-2024-0001?"))
    assert [e["type"] for e in events] == ["llm", "thinking", "tool_call", "tool_result", "llm", "answer"]
    assert events[1]["text"] == "I will look it up."                 # the reason is shown as thinking...
    assert events[2]["arguments"] == {"id": "CVE-2024-0001"}         # ...and is not passed to the tool
    assert events[3]["result"]["id"] == "CVE-2024-0001"
    assert events[-1]["text"] == "It is a wifi bug."
