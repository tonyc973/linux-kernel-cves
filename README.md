# Linux kernel CVEs, labeled for triage

Since 2024 the Linux kernel gets more than 25 new CVEs a day, and most of them come with no useful severity
information. This project builds a dataset of all ~22,000 Linux kernel CVEs in NVD and labels each one with what
kind of bug it is, who can trigger it, and what an attacker can get out of it.

- **The proposal**: [`docs/data-proposal.md`](docs/data-proposal.md): why this dataset, sources and licenses,
  sensitive data, schema, and how we will show it is useful.
- **A sample**: [`docs/sample.jsonl`](docs/sample.jsonl): 30 real records.

## Rebuild the data

```bash
python collect.py   # NVD -> data/raw.jsonl (about 5 minutes, no API key, standard library only)
pip install pytest && pytest
```

`data/` is not committed: it is 32 MB and the script rebuilds it.

## Label the data

Rules for people and for the LLM: [`docs/labeling-guide.md`](docs/labeling-guide.md). The 200 CVEs that people label
are saved with their text in [`labels/gold_cves.jsonl`](labels/gold_cves.jsonl), so labelling by hand needs neither
`collect.py` nor an API key. Only `llm` needs one: put it in a file named `.env` (it is never committed):
`OPENAI_API_KEY=sk-...`

```bash
pip install -r requirements.txt
python label.py human --name ana   # one person labels the 200 CVEs in the terminal (q = stop, resumes later)
python label.py resolve            # hand labels -> labels/gold.jsonl (if several people labelled, settle where they differ)
python label.py llm --gold         # the LLM labels the same 200 (a few cents)
python label.py report             # how often you agree, how often the LLM is right -> labels/report.md
python label.py llm                # if the LLM is good enough: label everything (~24,000 CVEs with gpt-4.1-mini, ~10-15 dollars, ~1 hour)
python label.py split              # train/validation files for training a model; the test set is labels/gold.jsonl
```

## Ask questions about the data

A small demo of tool calling: the LLM searches our CVEs with two tools (`search_cves`, `get_cve`) and answers in
plain English. It needs `data/` (made by `collect.py` and `label.py llm`) and the same `.env` key. Each question costs
less than a cent.

```bash
python server.py    # a web page at http://localhost:8000 that shows every model and tool call live
python agent.py "Explain CVE-2024-53104 and give me its fix commits."    # the same, in the terminal
```

The agent uses gpt-4o-mini, which is cheap and good enough to choose tools and filters. The page receives each step
as it happens through Server-Sent Events (`server.py` uses only the Python standard library).

## Credits

CVE records © The MITRE Corporation, used under the [CVE Program Terms of Use](https://www.cve.org/Legal/TermsOfUse).
This product uses the NVD API but is not endorsed or certified by the NVD.
