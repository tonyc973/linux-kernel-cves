# Linux kernel CVEs, labeled for triage

Since 2024 the Linux kernel gets more than 25 new CVEs a day, and most of them come with no useful severity
information. This project builds a dataset of all ~22,000 Linux kernel CVEs in NVD and labels each one with what
kind of bug it is, who can trigger it, and what an attacker can get out of it.

- **The proposal**: [`docs/data-proposal.md`](docs/data-proposal.md): why this dataset, sources and licenses,
  sensitive data, schema, and how we will show it is useful.
- **A sample**: [`docs/sample.jsonl`](docs/sample.jsonl): 30 real records.
- **Kernel case studies**: [`docs/cve-case-studies.md`](docs/cve-case-studies.md): the bugs behind the slide 9
  examples, their access requirements, and what the available evidence establishes.

**The agent in one minute** (silent, with captions):

https://github.com/user-attachments/assets/fd629bca-fcac-4b73-9349-250b29b86481

## Rebuild the data

```bash
python collect.py   # NVD -> data/raw.jsonl (about 5 minutes, no API key, standard library only)
pip install pytest && pytest
```

`data/` is committed: `data/raw.jsonl` (37 MB) is the NVD snapshot (24,804 CVEs, newest published 10 December 2026) the labels
were made from; running the script again gives a newer, larger one. `data/llm_labels_deepseek.jsonl` holds DeepSeek's
labels for all of them, and `data/llm_labels_deepseek_research.jsonl` the 52 CVEs labelled with lookups.

## Label the data

Rules for people and for the LLM: [`docs/labeling-guide.md`](docs/labeling-guide.md). The 200 CVEs that people label
are saved with their text in [`labels/gold_cves.jsonl`](labels/gold_cves.jsonl), so labelling by hand needs neither
`collect.py` nor an API key. Only `llm` needs one: put it in a file named `.env` (it is never committed).

The labelling LLM is **DeepSeek** (`deepseek-flash`) by default: `DEEPSEEK_API_KEY=sk-...` in `.env`. To use OpenAI
(`gpt-4.1-mini`, the model behind the labels made so far), also add `LLM_PROVIDER=openai`, or put it before a single
command: `LLM_PROVIDER=openai python label.py report`. Each provider has its own files, so their labels never mix:

| provider | labels | report |
|---|---|---|
| `deepseek` (default) | `data/llm_labels_deepseek.jsonl` | `labels/report_deepseek.md` |
| `openai` | `data/llm_labels.jsonl` | `labels/report.md` |

DeepSeek cannot force the answer into a JSON schema the way OpenAI can. `label.py` asks it for JSON, checks every
answer against the allowed values and asks again (up to 3 times) when an answer is blank or invalid.

```bash
pip install -r requirements.txt
python label.py human --name ana   # one person labels the 200 CVEs in the terminal (q = stop, resumes later)
python label.py resolve            # hand labels -> labels/gold.jsonl (if several people labelled, settle where they differ)
python label.py llm --gold         # the LLM labels the same 200 (a few cents)
python label.py report             # how often you agree, how often the LLM is right -> labels/report.md
python label.py llm                # if the LLM is good enough: label everything (~24,800 CVEs; DeepSeek ~3-7 dollars, cheapest
                                   #   outside 01-04 and 06-10 UTC on weekdays; gpt-4.1-mini ~10-15 dollars)
python label.py split              # train/validation files for training a model; the test set is labels/gold.jsonl
```

`python research.py IDS_FILE` labels the listed CVEs by what is true about the bug: DeepSeek may read the fix
commit, kernel source and the NVD entry before answering. It costs ~9 times as much per CVE as `label.py llm`, but
turns many `attacker: unclear` into a real answer. Results and costs: [docs/findings.md](docs/findings.md).

## Gold labels: two versions

| file | what the labels say | made by |
|---|---|---|
| `labels/gold.jsonl` | what the description supports (the guide's rule), with some outside knowledge mixed in | the team, from Claude Opus 5.5's proposals |
| `labels/gold_real.jsonl` | what is true about the bug, from the fix commit and the kernel code | the same, then 258 of the 600 fields re-checked by Claude Opus 5.5 against the code |

Use `gold_real.jsonl` to judge labels for triage (who can really trigger the bug), and `gold.jsonl` to judge how well
a model follows the guide. Each `gold_real` record says which fields were re-checked (`checked_against_reality`) and
the old gold value of every label that changed (`was_in_gold`); `labels/gold_review_claude-opus-5-5.jsonl` has the
evidence, confidence and reason for each check. Re-checked: every field another annotator disputed (206) and every
undisputed `attacker: unclear` (52). The other 342 fields are the original gold labels.

Most changes are `attacker`: the description often does not say who can reach the code, but the code does (`unclear`
falls from 91 to 47). A model that reads only the description cannot know this, so it scores lower against
`gold_real` (deepseek-flash `attacker` kappa: 0.61 against gold, 0.46 against gold_real).
`labels/agreement.md` compares every set of labels with both versions.

## Ask questions about the data

A small demo of tool calling: you ask a question in plain English, and an LLM (gpt-4o-mini) answers it by searching
our 24,455 labelled CVEs with two tools. Each question costs less than a cent.

![The agent answers a question; each step can be opened](docs/img/agent-answer.png)

### How it works

The CVEs do not fit in a prompt, so the model never reads them all. It only decides **which tool to call, with
which filters**. Our code runs the tool on the local files and sends the result back. This repeats until the model
has enough to answer.

```mermaid
sequenceDiagram
    actor U as User
    participant P as Web page
    participant A as server.py + agent.py
    participant M as gpt-4o-mini
    participant D as Our data (24,455 CVEs)
    U->>P: question
    P->>A: GET /ask?q=...
    loop until the model answers
        A->>M: question + tool results so far
        M-->>A: tool call: name, arguments, why
        A->>D: run the tool
        D-->>A: result (JSON)
        A-->>P: events: thinking, tool call, tool result
    end
    M-->>A: final answer
    A-->>P: event: answer
```

| tool | what the model can ask | what it gets back |
|---|---|---|
| `search_cves` | filters: a word in the text, `bug_type`, `attacker`, `impact`, year, exploited (CISA), max NVD CVSS; optionally counts by a field | how many CVEs match, the newest ones, and the counts |
| `get_cve` | one CVE ID | the full record: description, labels, scores, links to the fix commits |

Every tool call also has a `why`: one sentence in which the model says what it looks up. The page shows it as
"Thinking". The page gets each step the moment it happens, through Server-Sent Events, so you can watch the loop
work. Click a tool step to see the exact request the model sent and the result it got back.

### Run it on your computer

You need **git**, **[uv](https://docs.astral.sh/uv/)** (it installs Python and the packages) and an **OpenAI API
key**. The commands are the same on Windows, macOS and Linux. Run them in a terminal.

**0. Install uv** (once per computer), then close the terminal and open a new one:

```bash
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"   # Windows
curl -LsSf https://astral.sh/uv/install.sh | sh                                     # macOS and Linux
```

**1. Get the code**

```bash
git clone https://github.com/tonyc973/linux-kernel-cves.git
cd linux-kernel-cves
```

**2. Make a virtual environment and install the packages.** The environment (the `.venv` folder) keeps this
project's packages apart from the rest of your computer. uv downloads Python 3.12 if you do not have it.

```bash
uv venv --python 3.12
uv pip install --python .venv -r requirements.txt
```

Every command below starts with `uv run --python .venv`: it runs Python from this environment, so you never need to
activate it.

**3. Download the data** (15 MB). The CVEs and their labels are not in git, because they are large. This puts
`data/raw.jsonl` and `data/llm_labels.jsonl` in the folder, so you do not have to rebuild them:

```bash
uv run --python .venv python -c "import io, urllib.request, zipfile; zipfile.ZipFile(io.BytesIO(urllib.request.urlopen('https://github.com/tonyc973/linux-kernel-cves/releases/download/data-2026-12-15/cve-data.zip').read())).extractall()"
```

**4. Add your OpenAI key.** Make a file named `.env` in the `linux-kernel-cves` folder, with this one line (your
own key instead of `sk-...`). git ignores this file, so the key is never uploaded.

```
OPENAI_API_KEY=sk-...
```

**5. Start it**

```bash
uv run --python .venv python server.py
```

It prints `24455 CVEs loaded. Open http://localhost:8000`. Open that address in your browser and ask a question, for
example *Show me exploited use-after-free bugs from 2024*. Press `Ctrl+C` in the terminal to stop the server.

Or ask in the terminal, without the web page:

```bash
uv run --python .venv python agent.py "Explain CVE-2024-53104 and give me its fix commits."
```

**If something goes wrong**

| you see | what to do |
|---|---|
| `No module named ...` | the packages are missing: run step 2 again, from inside the `linux-kernel-cves` folder |
| `0 CVEs loaded` | the data is missing: run step 3, from inside the `linux-kernel-cves` folder |
| `Missing credentials` | the `.env` file is missing or is in another folder (step 4) |
| `insufficient_quota` or `invalid_api_key` on the page | the key is wrong, or its account has no credit |
| `Address already in use` (on Windows: `WinError 10048`) | something else uses port 8000: close the other `server.py` |

The code is short: [`agent.py`](agent.py) (tools and loop), [`server.py`](server.py) (web server, Python standard
library only) and [`web/index.html`](web/index.html) (the page).

## Presentations

- [01 — Proposal](docs/slides/01-propunere.pdf): what data we want and why.
- [02 — Dataset](docs/slides/02-dataset.pdf): what we built and what we learned. The source is [02-dataset.html](docs/slides/02-dataset.html).

## Credits

The code (collection, labelling, report, agent and web demo) and the slides were written by the team
with the assistance of Claude Code (Claude Opus 5.5). The team decided what to build, reviewed every
change and ran the tests; the model proposed and wrote code on request.

CVE records © The MITRE Corporation, used under the [CVE Program Terms of Use](https://www.cve.org/Legal/TermsOfUse).
This product uses the NVD API but is not endorsed or certified by the NVD.
