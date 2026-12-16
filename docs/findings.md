# Labelling findings: models, gold labels, costs, and how to combine them

What we learned while labelling the 24,804 Linux kernel CVEs with `bug_type`, `attacker` and `impact`, as of
2026-12-16. Agreement is Cohen's kappa (κ) unless a percentage is given. "Gold" is `labels/gold.jsonl`: the 200 CVEs
(seed 42) labelled by the team from Claude Opus 5.5's proposals.

Files named here are on these local branches (none pushed):

| branch | holds |
|---|---|
| `main` | the team's pipeline, `labels/gold.jsonl`, `labels/report.md` (gpt-4.1-mini) |
| `deepseek-labeller` | DeepSeek as the labeller, with prompt caching and cost report; `research.py`; this file |
| `claude-blind-labels` | Claude Sonnet 5.5's blind labels, `compare.py`, Claude Opus 5.5's review of disputed gold |
| `gold-reality` | the above plus `labels/gold_real.jsonl` (the reality version of gold) |
| `local-labelling-fixes` | older fixes (dedup in `collect.py`, a `check` command); not merged |
| `labelling-combined` | the pieces chosen to keep: DeepSeek labeller, `research.py`, this file, the Opus review, `gold_real`, the reports, the sample fix, your blind labels, and the fixed guide |

## 1. Who agrees with gold (description-only labels)

| annotator | n | bug_type | attacker | impact |
|---|---|---|---|---|
| gpt-4.1-mini (team's run) | 200 | 0.85 | **0.36** | 0.74 |
| deepseek-flash | 200 | 0.87 | **0.61** | 0.74 |
| Claude Sonnet 5.5, blind | 200 | 0.91 | 0.69 | 0.85 |
| a person (you), blind | 33 | 0.93 | 0.44 | 0.78 |

- `bug_type` is easy for everyone (κ ≥ 0.85). `attacker` is where annotators part ways.
- Sonnet and gpt-4.1-mini agree on `attacker` only at κ 0.53, so they are not making the same calls.
- Sonnet's high score is not independent evidence: gold was proposed by another Claude model, and both may share
  blind spots.
- Your 33 blind labels score lower on `attacker` mostly because you used kernel knowledge the description doesn't
  contain (section 3 shows this was often right).

## 2. Why DeepSeek beats gpt-4.1-mini on `attacker`

- **Recall by class (vs gold):** `local-privileged` 22/38 vs 6/38; `remote` 10/14 vs 3/14; `unclear` 72/91 vs 63/91.
  `attacker` errors fall from 85 to 53.
- **It follows guide rule 2** (operations only root can do, such as mounting or loading modules, make the attacker
  `local-privileged`). gpt-4.1-mini mostly calls those `local-unprivileged` or `unclear`.
- **Not the prompt:** removing the worked example from the prompt changes 22 of 200 answers and leaves `attacker` at
  κ 0.60. The gain comes from the model.
- **Shared mistakes:** of the 39 CVEs both get wrong, 28 have the same wrong answer, which points at ambiguous
  descriptions or gold, not at either model.
- Its reasons are shorter (median 40 words vs 72).

## 3. How good is gold itself?

**Round 1:** Claude Opus 5.5 re-checked every field where some annotator disagreed with gold (206 fields), with web
lookups where needed (72 used one). Confidence: high 59, medium 119, low 28.

| | bug_type | attacker | impact | total |
|---|---|---|---|---|
| gold breaks the guide's own rules | 2 | 33 | 11 | 46 |
| gold is wrong about the real bug | 4 | 27 | 19 | 50 |

**Round 2:** Opus checked the 52 undisputed `attacker: unclear` labels against the fix commit and the code. 25 were
not really unclear: 12 `local-unprivileged`, 10 `local-privileged`, 2 `remote`, 1 `physical-device`. The 27 that
stayed `unclear` are reached through failed allocations, probe/remove error paths, firmware or hardware faults.

**Result: `labels/gold_real.jsonl`.** 258 of 600 fields were checked against reality; 75 labels differ from gold
(`attacker` 52, `impact` 19, `bug_type` 4); `attacker: unclear` falls from 91 to 47. Each record lists the fields
checked and the old value of every changed label; the review file has the evidence behind each.

**Scores against both versions:**

| annotator | bug_type: gold → real | attacker: gold → real | impact: gold → real |
|---|---|---|---|
| deepseek-flash | 0.87 → 0.87 | 0.61 → **0.46** | 0.74 → 0.73 |
| gpt-4.1-mini | 0.85 → 0.85 | 0.36 → 0.25 | 0.74 → 0.68 |
| Claude Sonnet 5.5 | 0.91 → 0.90 | 0.69 → 0.49 | 0.85 → 0.79 |
| you (33) | 0.93 → 0.96 | 0.44 → **0.48** | 0.78 → 0.82 |
| old gold | 1 → 0.98 | 1 → 0.65 | 1 → 0.87 |

Every model loses on `attacker` against reality: the answer is often not in the description. You are the only
annotator who gains.

**Problems found in the guide** (fixed in `docs/labeling-guide.md` on `labelling-combined`; every label above was
made with the old guide):
- Rule 2 (mounting needs root) conflicts with the user-namespace convention: an ordinary user can mount many file
  systems inside a user namespace.
- The user-namespace convention is applied too widely, e.g. to Wi-Fi ioctls and ovpn's `GENL_ADMIN_PERM`, which
  need capabilities in the initial namespace.
- "Out-of-bounds read → `information-leak`" is wrong when the over-read stays inside the kernel and nothing reaches
  user space; that is `denial-of-service` or `unclear`.
- A "latent" or "potential" use-after-free (no path triggers it) still gets labelled as one; the guide should say
  what to do with fixes that are only hardening.

**Data problem:** the fix-commit links for CVE-2026-89611 point to an unrelated commit.

## 4. Letting DeepSeek look things up (`research.py`)

DeepSeek gets three tools: the fix commit's diff (GitHub mirror), lines of kernel source matching a pattern, and the
NVD entry (CVSS vectors, CWEs). It is told to label what is true, not what the description says. Test set: the 52
CVEs Opus checked in round 2 (all `attacker: unclear` in gold), scored against `gold_real`. Both runs at off-peak
prices on 2026-12-16.

| | plain (description only) | research (with tools) |
|---|---|---|
| `attacker` right | 28/52, κ **0.05** | 32/52, κ **0.42** |
| `attacker` answers | 51 `unclear`, 1 other | 22 `unclear`, 30 definite |
| of the 25 Opus changed: right | 0 | 14 |
| of the 27 Opus kept `unclear`: right | 27 | 18 |
| `impact` right | 36/52 | 40/52 |
| `bug_type` right | 45/52 | 44/52 |
| tool calls | — | 137 (median 2 per CVE, 11 CVEs used none) |
| input tokens (cached / not) | 108k / 11k | 530k / 186k |
| output tokens | 4k | 17k |
| **cost for 52** | **$0.0045** | **$0.040** (~9×) |
| cost per CVE | $0.00009 | $0.00077 |
| time for 52 | seconds | ~5 minutes |

- **What it buys:** plain mode can only say `unclear` here, which is useless for triage. Research mode commits to an
  answer on 30 of 52 and is right on 14 of the 25 that really have one; `attacker` κ goes from 0.05 to 0.42.
- **Where it errs:** mostly the privileged/unprivileged line (6 swaps) and calling an error path reachable when it
  isn't (9 definite answers where Opus kept `unclear`). Several of those are judgement calls the reviewers flagged
  themselves (KUnit test code, driver unbind, firmware files only root can install).
- **Caveat:** "right" means "agrees with Opus". 36 of the 52 Opus verdicts are medium or low confidence, so neither
  is ground truth. Where Opus was highly confident (16), research agrees on 13 and plain on 14 (most of those are
  `unclear` cases).
- **Why it's slow:** several sequential round trips per CVE (DeepSeek → GitHub → DeepSeek), whole source files
  downloaded, and NVD allows only 5 requests per 30 s without a key.

**Cost of each way to label, per CVE and for the whole corpus:**

| method | per CVE | 24,804 CVEs | notes |
|---|---|---|---|
| deepseek-flash, plain | ~$0.0001 | ~$2.90 (measured) | 83–85% of input from the cache |
| deepseek-flash, research | ~$0.0008 off-peak | ~$19 off-peak, ~$38 peak | NVD's rate limit would make it take ~16 h; drop that tool or get a free NVD key |
| research only where plain says `unclear` | — | ~$9 off-peak | 11,474 CVEs, 10,617 of them have fix commits |
| Claude Opus 5.5 subagents (round 2) | rough guess $0.02–0.06 | not practical | 2 agents, ~175k tokens reported; API prices $4/$20 per M tokens |
| a person | 1–2 min | ~500 h | needs kernel knowledge for `attacker` |

## 5. How to combine all of this

1. **Keep two gold sets and say which one a number uses.** `gold.jsonl` measures "follows the guide from the
   description"; `gold_real.jsonl` measures "is right about the bug". For triage and the ranking evaluation, use
   `gold_real`.
2. **Final labels per field:**
   - `bug_type` and `impact`: plain deepseek-flash (κ 0.87 / 0.73 against reality; the description is enough).
   - `attacker`: plain deepseek-flash, then research mode for the 11,474 CVEs where plain says `unclear` (~$9, mostly
     kernel.org CVEs with fix commits). Keep both values and a `source` field (`description` / `research`), so the
     dataset can be used either way.
3. **Use disagreement as a confidence signal.** Where plain DeepSeek, research DeepSeek and (on gold) Sonnet agree,
   trust the label. Where they don't, flag it: those are the cases that needed Opus or a person in sections 3–4. Spend
   expensive review only there.
4. **Re-run plain DeepSeek with the fixed guide** (the four problems in section 3 are fixed on `labelling-combined`):
   it costs ~$3, and every later comparison gets cleaner. Gold still follows the old guide on those four points.
5. **Ask a person for a small blind check of `gold_real`**: about 30 of the changed `attacker` labels. That is the
   only way to know whether Claude-checked gold is right, rather than only consistent with Claude.
6. **Then run the ranking evaluation** (the 106 CISA-exploited CVEs vs CVSS) with the combined labels, once with
   description-only `attacker` and once with research `attacker`, to show whether looking things up helps triage.
