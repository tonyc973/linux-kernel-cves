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
