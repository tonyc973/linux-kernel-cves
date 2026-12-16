# Datasheet: Linux kernel CVEs labelled for triage

## Identification

| Field | Answer |
|---|---|
| Dataset name | linux-kernel-cves |
| Team members | Antonie Chirilus, Maracine Razvan, TODO: other members |
| Project title | Linux kernel CVEs labelled for triage: bug type, attacker, impact |
| Dataset version / date | v1, NVD snapshot of 6 Dec 2026; labels of 15 Dec 2026 |
| Where the data is stored (link) | https://github.com/tonyc973/linux-kernel-cves |
| License | Our labels: CC BY 4.0. Our code: MIT. CVE text: [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse). See 7.1. |

## 1. Motivation and use cases

**1.1 Why was the dataset created?**
Since February 2024 the kernel team issues a CVE for almost every fixed bug: 4,368 in 2024, 5,699 in 2025 and
10,755 in 2026 so far, more than 25 a day. Public data does not help to triage them: 28% of kernel.org CVEs have no
CVSS score, CVSS gives almost all others 5.5 or 7.8, and the CWE is missing for half of all CVEs. The task is
**text classification**: from the CVE description, predict three fields: `bug_type`, `attacker` and `impact`.
Existing sets such as CVEfixes, Big-Vul and DiverseVul link CVEs to vulnerable code, for bug detection. They do not
say who can trigger a bug or what it gives an attacker, and they do not cover the CVEs issued since 2024.

**1.2 What other tasks could it be used for?**
Ranking CVEs for patching. Retrieval and question answering over kernel CVEs. Studying how kernel CVEs changed over
time. Linking CVEs to their fix commits. A benchmark for structured extraction by LLMs.

**1.3 Which kind of project is this?** Dataset. We also built a small demo app on top of it (1.4).

**1.4 App projects: what does the app do, and what is its API?**
A proof of concept that shows the dataset in use. A security engineer asks a question in plain English, e.g. "Which
CVEs does CISA say are exploited, but got a CVSS of only 5.5 from NVD?". An LLM agent (gpt-4o-mini) answers by
calling two tools on our files in a loop, until it has enough to answer. A web page shows every step live: the
model's reason for each call, the tool request and the tool response. It runs with `python server.py`; the code is
in `agent.py`, `server.py` and `web/index.html`.

| Method | Endpoint / function | Input | Output |
|---|---|---|---|
| GET | `/` | – | the web page |
| GET | `/ask?q=<question>` | a question | Server-Sent Events, one per step: model call, thinking, tool call, tool result, answer |
| tool | `search_cves` | filters: text, `bug_type`, `attacker`, `impact`, year, exploited, max NVD CVSS; optional count by a field | number of matches, the newest matches, optional counts |
| tool | `get_cve` | a CVE ID | the full record with labels and fix-commit links |

**1.5 What will you do with the dataset, and what does it measure?**
We measure how well LLMs extract security facts from commit-message-style text. Each model labels the 200 gold CVEs,
and we compare its labels with the gold ones (Cohen's kappa and macro-F1 per field). We tested gpt-4o-mini and
gpt-4.1-mini, and we label the full set with gpt-4.1-mini. **Success** means kappa of at least 0.6 ("substantial")
on each field. Today `bug_type` (0.85) and `impact` (0.74) pass, but `attacker` (0.36) does not. A second test
checks if the labels are useful in practice: do they find the CVEs that attackers really use better than the CVSS
score does? They do: 21 of 31 exploited CVEs, against 8 for CVSS (section 5.5).

**1.6 User stories**

| As a ... | I want to ... | So that ... | Done when ... |
|---|---|---|---|
| NLP researcher | compare several LLMs against the 200 gold labels | I know which model can be trusted to triage CVEs | `python label.py report` gives kappa and macro-F1 per field for each model |
| security engineer at a Linux distribution | filter today's kernel CVEs by `attacker` (`remote`, `local-unprivileged`) and `impact` (`privilege-escalation`, `memory-corruption`) | I review the dangerous ones first and skip the rest | one query returns these CVEs with their fix commits |
| vulnerability-prioritisation researcher | rank CVEs by our labels and by CVSS | I can show whether our labels add information beyond CVSS | we report how many of the CISA-exploited CVEs each one finds (section 5.5) |
| ML developer | train a small, cheap classifier on the LLM labels and test it on the gold labels | I can label new CVEs without paying for an LLM | a baseline (e.g. TF-IDF + logistic regression) reports macro-F1 on the test split |
| dataset maintainer | rebuild the set with two commands | it keeps up with the 25+ new CVEs a day | `collect.py` and `label.py llm` reproduce the files and label only the new CVEs |

## 2. Composition

**2.1 What does one instance represent?** One CVE about the Linux kernel: its NVD description and metadata, the
hashes of its fix commits, and three triage labels (`bug_type`, `attacker`, `impact`).

**2.2 How many instances are there?**

| Type / category | Count |
|---|---|
| CVEs issued by kernel.org | 20,692 |
| CVEs issued by MITRE | 1,556 |
| CVEs issued by Red Hat | 1,221 |
| CVEs issued by Qualcomm / Android (vendor kernels) | 654 |
| CVEs issued by others (Google, Ubuntu, ZDI, ...) | 332 |
| **Total** | **24,455** |
| ... of which have gold labels (checked by a person) | 200 |
| ... of which have LLM labels (gpt-4.1-mini) | 24,455 (all; counts per value in `labels/report.md`, section 4) |

Gold label counts. `bug_type`: use-after-free 39, out-of-bounds 35, other 34, null-pointer 31, memory-leak 20,
race 15, missing-check 10, integer-overflow 8, uninitialized-memory 7, speculation 1. `attacker`: unclear 91,
local-unprivileged 48, local-privileged 38, remote 14, physical-device 9. `impact`: denial-of-service 87,
memory-corruption 52, unclear 24, information-leak 17, none 13, privilege-escalation 7.

**2.3 Data schema.** JSON Lines, one object per line. The CVE data is in `data/raw.jsonl`. The labels are in
`labels/gold.jsonl` (gold) and `data/llm_labels.jsonl` (LLM). They are joined by `id`.

| Field | Type | Description | Example value |
|---|---|---|---|
| `id` | string | CVE ID | `CVE-2023-53675` |
| `published` | date string | date published in NVD | `2025-10-07` |
| `source` | string | who issued the CVE | `kernel.org` |
| `title` | string / null | first line of a kernel.org description | `scsi: ses: Fix possible desc_ptr out-of-bounds accesses` |
| `subsystem` | string / null | text before the first colon of the title | `scsi` |
| `description` | string | full English description, emails masked | `In the Linux kernel, ...` |
| `cwes` | list of strings | weakness types, may be empty | `["CWE-125"]` |
| `cvss` | object | one base score per scoring source | `{"kernel.org": 8.8, "NVD": 7.1}` |
| `exploitation` | string / null | CISA SSVC verdict: `none`, `poc`, `active` | `none` |
| `fix_commits` | list of strings | git hashes of the fix commits | `["414418ab..."]` |
| `bug_type` | enum (10 values) | what goes wrong in the code | `out-of-bounds` |
| `attacker` | enum (5 values) | who can trigger the bug | `unclear` |
| `impact` | enum (6 values) | worst plausible result | `unclear` |
| `reason` | string | short explanation of the labels, written by the assisting model (gpt-4.1-mini for LLM labels, Claude Opus 5.5 for gold labels) | `The description states ...` |
| `model` | string | LLM labels only: which model | `gpt-4.1-mini` |

One complete instance, exactly as in the files (list of commits shortened to save space):

```json
{"id": "CVE-2023-53675", "published": "2025-10-07", "source": "kernel.org", "title": "scsi: ses: Fix possible desc_ptr out-of-bounds accesses", "subsystem": "scsi", "description": "In the Linux kernel, the following vulnerability has been resolved:\n\nscsi: ses: Fix possible desc_ptr out-of-bounds accesses\n\nSanitize possible desc_ptr out-of-bounds accesses in\nses_enclosure_data_process().", "cwes": ["CWE-125"], "cvss": {"kernel.org": 8.8, "NVD": 7.1}, "exploitation": "none", "fix_commits": ["414418abc19fa4ccf730d273061a426c07a061d6", "4b8cae410472653a59e15af62c57c49b8e0a1201", "..."]}
{"id": "CVE-2023-53675", "bug_type": "out-of-bounds", "attacker": "unclear", "impact": "unclear"}
```

**2.4 How can an instance be uniquely identified?** By its CVE ID (`id`). Each ID appears once.

**2.5 Relationships between instances.** A duplicate means the same CVE ID. NVD returns each CVE once, and we
checked that no ID appears twice. 48 CVEs (22 groups, mostly Qualcomm 2014–2015) have exactly the same description text but different
IDs. We kept them and did not mark them. CVEs from the same subsystem share the `subsystem` value.

**2.6 Is any information missing or left out?** Missing in the source: CVSS for 5,788 CVEs (28% of kernel.org CVEs,
mostly recent ones not yet scored), CWE for 12,177 (50%), the CISA verdict for 14,219 (58%). `title`, `subsystem`
and `fix_commits` are empty for the 3,763 CVEs not issued by kernel.org, because their descriptions are not commit
messages. We left out on purpose: rejected CVEs, the commit diffs, affected versions and other reference links.

## 3. Collection process

**3.1 Where does the data come from?**

| Source | Link / reference | Format | Instances taken |
|---|---|---|---|
| NVD | [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | JSON API | 24,455 CVEs |
| git.kernel.org (stable tree) | `https://git.kernel.org/stable/c/<hash>` links inside the NVD references | URLs (we keep only the hash) | fix commits for 20,692 CVEs (5.3 per CVE on average) |
| CISA SSVC | included in the NVD records | JSON field | a verdict for 10,236 CVEs |

**3.2 How was it collected or extracted?**
`collect.py` (Python standard library only) asks NVD for every CVE whose description contains the exact phrase
"Linux kernel". It takes about five minutes and needs no API key. Two LLMs were used, **only for the three label
fields**:
- **gpt-4.1-mini** (OpenAI API) labels the full set with `label.py llm`. It gets the labelling guide
  (`docs/labeling-guide.md`) as the system prompt and one description as input. Its answer is forced into the
  allowed values (structured outputs, temperature 0) and includes a short `reason`. We checked it against the 200
  gold labels (section 4.2). gpt-4o-mini was tried first and dropped because it was worse.
- **Claude Opus 5.5** (through Claude Code) assisted with the 200 gold CVEs: it proposed labels and wrote the
  `reason` for each. The team decided every final label (section 3.3).

**3.3 Who labelled the data and how was agreement checked?**
Gold labels were produced by all team members with the assistance of Claude Code (Claude Opus 5.5). The team
decided every final label; the model was used as an assistant: it proposed labels and wrote the `reason` for each
CVE, and the team checked them against the guide. The team kept all of the model's proposals. Because the team
reviewed the model's proposals instead of labelling blind, we have no independent human–human agreement score. We
measured agreement only between gpt-4.1-mini and the gold labels (section 4.2).

**3.4 Time frame.** We downloaded the data on 6 Dec 2026, and the labels were made on 7–15 Dec 2026. The CVEs were
published between 27 Jul 1999 and 5 Dec 2026, and 85% of them since 2024.

**3.5 Is this all the data, or a sample?** All non-rejected NVD CVEs with the phrase "Linux kernel" at download time.
Kernel CVEs whose description does not use this phrase are missing. The gold set is a random sample of 200 (seed 42).

## 4. Preprocessing and cleaning

**4.1 Cleaning steps**
1. Drop CVEs with status "Rejected". (NVD returns each CVE once; we checked that no ID appears twice.)
2. Replace every email address in descriptions with `<email>` (379 descriptions are affected).
3. Keep only the English description, and leave its text unchanged otherwise (no lowercasing or trimming).
4. Take `title` and `subsystem` from the first line of kernel.org descriptions.
5. Take `fix_commits` from git.kernel.org/stable/c/ reference links.
6. Reduce CVSS to one base score per source (the newest CVSS version wins).
7. Drop the placeholder CWEs `NVD-CWE-Other` and `NVD-CWE-noinfo`, which mean "no real CWE".

**4.2 How was the quality of the labels checked?**
All 200 gold CVEs were checked by hand (random sample, seed 42). gpt-4.1-mini compared with gold:

| field | correct | Cohen's kappa | macro-F1 |
|---|---|---|---|
| bug_type | 88% | 0.85 | 0.88 |
| attacker | 57% | 0.36 | 0.46 |
| impact | 82% | 0.74 | 0.77 |

So about 12% of `bug_type`, 43% of `attacker` and 18% of `impact` LLM labels are likely wrong. Every disagreement is
listed with the model's reason in `labels/report.md`.

`attacker` is the hardest field, because the description rarely says who can trigger the bug. The model fails in
two opposite ways:

- **It does not consistently apply access requirements.** The most common error (23 cases) is gold
  `local-privileged` and LLM `unclear`. CVE-2023-53514 describes device-name allocations left behind during
  cleanup before module unloading. The module-unloading route requires `CAP_SYS_MODULE`, supporting
  `local-privileged` for that route; the LLM answered `unclear`.
  See the [`delete_module(2)` permission check](https://man7.org/linux/man-pages/man2/delete_module.2.html).
- **It guesses too much.** For CVE-2018-11836, a bug in a WLAN driver, the model answered `remote` because "WLAN
  functions typically handle network packets from remote sources". The text does not say this, so it is a guess.
  For CVE-2021-47089, the bug is triggered by running `cat` on a debug file. The model said any local user can run
  `cat` (`local-unprivileged`), but starting the program does not grant access to its input file. The debugfs
  root directory is accessible only to root by default; access can be changed through mount options and
  also depends on individual file permissions. See the [kernel debugfs documentation](https://docs.kernel.org/filesystems/debugfs.html).

The [kernel case studies](cve-case-studies.md) explain these three bugs, the relevant kernel interfaces, and
the limits of the evidence. The guide already mentions module unloading and debugfs permissions; these
disagreements alone do not establish that the model lacked that knowledge.

**4.3 Is the raw data kept? Is the code available?** Yes. All code (`collect.py`, `label.py`, tests) is in the
repository, with a 30-record sample (`docs/sample.jsonl`), the 200 gold CVEs with their text
(`labels/gold_cves.jsonl`) and the gold labels. The full data is too big to keep in git, so it is a separate
download: the GitHub Release
[`data-2026-12-15`](https://github.com/tonyc973/linux-kernel-cves/releases/tag/data-2026-12-15) has one zip file
(15 MB) with `data/raw.jsonl` (the 24,455 CVEs) and `data/llm_labels.jsonl` (their gpt-4.1-mini labels). A Release
is a download page on GitHub: the files stay exactly as they were when we made the labels, even if NVD changes
later. The README shows the one command that downloads and unpacks it. You can also rebuild the CVEs with
`collect.py`, but NVD keeps adding CVEs, so you would get a newer, bigger set.

## 5. Splits and evaluation

**5.1 Splits**

| Split | Instances | Notes |
|---|---|---|
| Train | 21,830 | LLM labels, `data/train.jsonl` |
| Validation | 2,425 | LLM labels, `data/validation.jsonl` |
| Test | 200 | gold labels decided by the team (section 3.3), `labels/gold.jsonl` |

**5.2 How were the splits made?** Test is the random gold sample. We evaluate LLMs without training them
(the guide is the prompt), so our own experiments use only the test split. Train and validation are offered for
anyone who wants to train or fine-tune a smaller model on the LLM labels: a random 90/10 split of the
other 24,255 CVEs, made with `python label.py split`. We split by description text, not by CVE ID, so CVEs with
the same text always land in the same file.

**5.3 Leakage.** No gold CVE shares its description with any other CVE. The 22 groups of identical descriptions are
each in one split (checked: no text appears in both train and validation). One leak we know of: we tuned the guide once on the test set,
after seeing gpt-4o-mini's mistakes on it (section 6).

**5.4 Metrics.** Cohen's kappa and macro-F1 per field, because the classes are very unbalanced (accuracy is shown
only for reference). For the exploited-CVE test: how many of the exploited CVEs each filter finds (section 5.5).

**5.5 Second test: do the labels find the CVEs that attackers use?**
CISA says which CVEs are exploited: used in real attacks, or with a public proof of concept. We take the kernel.org
CVEs that CISA has checked (9,706); 31 of them are exploited. A security team that can patch only some CVEs first
would like a filter that keeps these 31. We compare two filters:

| filter | CVEs it keeps | exploited CVEs it finds |
|---|---|---|
| our labels: `impact` is `privilege-escalation` or `memory-corruption` | 2,858 | **21 of 31** |
| the NVD CVSS score is 7.0 or more (the usual "high" threshold) | 1,722 | 8 of 31 |

Our filter keeps more CVEs, but finds almost three times as many exploited ones. It also finds them more often per
CVE kept: 1 in 136, against 1 in 215 for CVSS. The other way round: 23 of the 106 exploited CVEs in the whole set got
an NVD score of 5.5 or less, so a team that trusts CVSS would skip them.

Two limits. 31 is a small number, so the result is a strong hint, not a proof. And we test only on kernel.org CVEs:
older CVEs (MITRE, Red Hat) often say "allows local users to gain privileges" in the text itself, which would make
our labels look better than they are. Labels are the LLM's, with the 200 gold labels used where they exist.

## 6. Known errors and limitations

| Problem | How often (estimate) | How you found it | Fixed? |
|---|---|---|---|
| LLM `attacker` labels wrong. Mostly gold says `local-privileged` and the LLM says `unclear` (23 cases) | 43% (86 of 200 gold) | `label.py report` | partly: new guide rules took gpt-4o-mini from 0.22 to 0.25; gpt-4.1-mini reaches 0.36 |
| LLM `impact` and `bug_type` labels wrong (e.g. a memory error labelled only as a crash) | 18% and 12% (of 200 gold) | `label.py report` | partly, same guide rules |
| Gold labels were proposed by an LLM and reviewed by the team. Reviewers may have been influenced by the LLM's answer. | all 200 gold labels; error rate unknown | known from how we made them | no: a second person should label ~50 gold CVEs blind |
| The guide was tuned on the same 200 gold CVEs used to test the LLM, so the kappa scores are too optimistic | all reported scores | known from our process | no: future rule changes should use a separate set |
| The gold set is 85% kernel.org (2024–2026), so LLM accuracy on older CVEs (1999–2023, mostly MITRE and Red Hat, written in another style) is **not measured**. Their labels look very different (`local-unprivileged` 56% vs 24% in gold). | ~3,700 CVEs (15%) | label counts | no |
| CVEs that are not about mainline Linux: other software matched by the keyword (e.g. CVE-2026-33317 is OP-TEE), and vendor Android/Qualcomm drivers | ~0.5% (1 of 200 gold) and 654 CVEs (2.7%) | manual check; counts by `source` | no; vendor CVEs can be filtered by `source` |
| CVSS / CWE / CISA verdict missing in the source | 28% / 50% / 58% | field counts | no, the source does not have them |

**6.1 Biases or gaps.** 85% of CVEs are from 2024–2026, because kernel.org started issuing CVEs. Older years are
small and written in another style ("allows local users to ..."). Labels depend only on the description, and
kernel commit messages usually describe the bug, not the attacker. Busy subsystems (networking, file systems, GPU
drivers) appear much more often than others. All text is English.

**6.2 What should this dataset NOT be used for?** Not for deciding a CVE is safe to ignore: about 43% of LLM
`attacker` labels are wrong. Not as a replacement for CVSS or a vendor advisory. Not as ground truth for a bug's real
exploitability, because labels say what the description shows, not what an exploit can do. Not for judging the
developers named in the descriptions.

## 7. Legal and ethical notes

**7.1 Are you allowed to use and share the source data?** Yes. The CVE text falls under the
[CVE Program Terms of Use](https://www.cve.org/Legal/TermsOfUse): a free, permanent licence to copy and change it, if
we keep MITRE's copyright notice. NVD data is a US government work. NVD asks for this notice: *"This product uses the
NVD API but is not endorsed or certified by the NVD."* The kernel code is GPL-2.0, but we keep only commit hashes.
LLM outputs are used under the OpenAI and Anthropic terms, which allow this use.

**7.2 Personal or sensitive information?** The records are public vulnerability reports. Kernel descriptions are
commit messages, and some contain developers' email addresses. We replace every email with `<email>` during download
(379 descriptions). Names of developers and reporters stay, because they are public in the kernel history. We release
no exploit code.

## 8. Repository and progress presentations

**8.1 Repository**

| Item | Answer |
|---|---|
| Repository link | https://github.com/tonyc973/linux-kernel-cves |
| Instructors given access (yes / date) | TODO |

**8.2 Progress presentations**

| Date | What we presented (one line) | Slides link |
|---|---|---|
| TODO | Data proposal: sources, schema, sensitive data, how we show the set is useful (green light) | [01-propunere.pdf](slides/01-propunere.pdf) |
| TODO | Dataset: labelling pipeline, gold set, LLM agreement, known errors, exploited CVEs, splits, agent demo | [02-dataset.pdf](slides/02-dataset.pdf) |
