import pytest

import label


def test_every_label_is_explained_in_the_guide():
    guide = label.GUIDE.read_text(encoding="utf-8")
    for field, values in label.FIELDS.items():
        assert f"`{field}`" in guide
        for value in values:
            assert f"`{value}`" in guide, f"{field}={value} is missing from the labeling guide"


def test_gold_sample_is_picked_once_and_then_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(label, "RAW", tmp_path / "raw.jsonl")
    monkeypatch.setattr(label, "LABELS", tmp_path / "labels")
    monkeypatch.setattr(label, "GOLD_CVES", tmp_path / "labels" / "gold_cves.jsonl")
    monkeypatch.setattr(label, "GOLD_SIZE", 3)
    for i in range(10):
        label.append_jsonl(label.RAW, {"id": f"CVE-2024-{i:04d}", "description": f"text {i}"})

    first = label.gold_cves()
    label.append_jsonl(label.RAW, {"id": "CVE-2026-9999", "description": "new"})  # new CVEs arrive later...
    label.RAW.write_text("")                                                      # ...or NVD loses them all
    assert label.gold_cves() == first                                             # the sample does not change
    assert len({cve["id"] for cve in first}) == 3
    assert all(cve["description"].startswith("text") for cve in first)            # and keeps its text


def test_agreement():
    a = {"1": {"impact": "none"}, "2": {"impact": "none"}, "3": {"impact": "unclear"}, "4": {"impact": "unclear"}}
    assert label.agreement(a, a, "impact") == (4, 1.0, 1.0, 1.0)  # identical labels: perfect on every measure

    b = {"1": {"impact": "none"}, "2": {"impact": "unclear"}, "3": {"impact": "unclear"}, "5": {"impact": "none"}}
    n, same, kappa, f1 = label.agreement(a, b, "impact")
    assert n == 3                 # only CVEs 1, 2 and 3 were labelled by both
    assert round(same, 2) == 0.67  # 2 of the 3 match
    assert 0 < kappa < 1


def test_split_keeps_gold_out_and_same_text_together(tmp_path, monkeypatch):
    for name in ("RAW", "LLM_LABELS", "GOLD", "TRAIN", "VALIDATION"):
        monkeypatch.setattr(label, name, tmp_path / f"{name}.jsonl")
    monkeypatch.setattr(label, "VALIDATION_SHARE", 0.5)
    texts = ["a", "b", "c", "d", "same", "same"]
    for i, text in enumerate(texts):
        label.append_jsonl(label.RAW, {"id": f"CVE-{i}", "description": text})
        label.append_jsonl(label.LLM_LABELS, {"id": f"CVE-{i}", "impact": "none"})
    label.append_jsonl(label.GOLD, {"id": "CVE-0", "impact": "none"})

    label.split()
    train, validation = label.read_jsonl(label.TRAIN), label.read_jsonl(label.VALIDATION)
    ids = [cve["id"] for cve in train + validation]
    assert sorted(ids) == ["CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5"]   # every CVE once, the gold one left out
    assert all(cve["impact"] == "none" for cve in train + validation)    # the LLM labels are attached
    same = {cve["id"] for cve in validation if cve["description"] == "same"}
    assert same in (set(), {"CVE-4", "CVE-5"})                           # identical texts never split up


class FakeDeepSeek:
    """Answers with the given reply texts in turn and remembers every request. No API call, no cost."""
    def __init__(self, *replies):
        self.replies, self.requests = list(replies), []
        self.chat = self.completions = self  # so that client.chat.completions.create(...) works

    def create(self, **request):
        self.requests.append(request)
        message = type("Message", (), {"content": self.replies.pop(0)})
        usage = type("Usage", (), {"prompt_tokens": 100, "prompt_cache_hit_tokens": 90, "completion_tokens": 20})
        return type("Reply", (), {"choices": [type("Choice", (), {"message": message})], "usage": usage})


GOOD = '{"reason": "r", "bug_type": "race", "attacker": "remote", "impact": "none"}'


def test_deepseek_reply_is_checked_and_asked_again(monkeypatch):
    monkeypatch.setattr(label, "PROVIDER", "deepseek")
    client = FakeDeepSeek("   ", '{"reason": "r", "bug_type": "typo"}', GOOD)  # blank, then invalid, then fine
    record, used = label.ask_llm(client, {"id": "CVE-1", "description": "text"})
    assert used == {"cached": 270, "uncached": 30, "output": 60}  # all three tries are counted
    assert record == {"id": "CVE-1", "reason": "r", "bug_type": "race", "attacker": "remote", "impact": "none",
                      "model": label.MODEL}
    first = client.requests[0]
    assert first["response_format"] == {"type": "json_object"}
    assert first["extra_body"] == {"thinking": {"type": "disabled"}}
    assert "json" in first["messages"][0]["content"].lower()             # DeepSeek's JSON mode requires the word
    assert first["messages"][0]["content"].startswith(label.GUIDE.read_text(encoding="utf-8"))  # guide unchanged
    assert [r["temperature"] for r in client.requests] == [0, 0.5, 0.5]


def test_deepseek_gives_up_after_three_bad_replies(monkeypatch):
    monkeypatch.setattr(label, "PROVIDER", "deepseek")
    with pytest.raises(ValueError, match="no valid answer"):
        label.ask_llm(FakeDeepSeek("", "", "not json", GOOD), {"id": "CVE-1", "description": "text"})


def test_each_provider_keeps_its_own_labels_and_report():
    files = [(p["labels"], p["report"]) for p in label.PROVIDERS.values()]
    assert len(set(files)) == len(files)
    assert label.PROVIDERS["openai"]["labels"].name == "llm_labels.jsonl"  # the gpt-4.1-mini labels made so far


def test_peak_hours_and_cost():
    from datetime import datetime
    assert label.is_peak(datetime(2026, 12, 16, 7))       # Wednesday 07:00 UTC
    assert not label.is_peak(datetime(2026, 12, 16, 13))  # Wednesday 13:00 UTC
    assert not label.is_peak(datetime(2026, 12, 19, 7))   # Saturday
    used = {"cached": 2_000_000, "uncached": 1_000_000, "output": 1_000_000}
    assert label.cost(used, (0.006, 0.3, 1.2), peak=True) == 0.006 * 2 + 0.3 + 1.2
    assert label.cost(used, (0.006, 0.3, 1.2), peak=False) == (0.006 * 2 + 0.3 + 1.2) / 2
    assert label.cost(used, None, peak=True) is None


def test_every_request_starts_with_the_same_text(monkeypatch):
    monkeypatch.setattr(label, "PROVIDER", "deepseek")
    client = FakeDeepSeek(GOOD, GOOD)
    label.ask_llm(client, {"id": "CVE-1", "description": "one"})
    label.ask_llm(client, {"id": "CVE-2", "description": "two"})
    first, second = (r["messages"] for r in client.requests)
    assert first[0] == second[0]                       # the cached part is identical
    assert first[1]["content"] != second[1]["content"]  # only the description, at the end, changes
