"""Label every CVE with bug_type, attacker and impact, and measure how far the labels can be trusted.

Four commands, run in this order:

    python label.py llm                  the LLM labels every CVE in data/raw.jsonl     -> data/llm_labels.jsonl
                                         (add --gold to label only the 200 gold CVEs: a cheap test of the guide)
    python label.py human --name ana     one person labels the gold sample by hand      -> labels/human_ana.jsonl
    python label.py resolve              hand labels -> final gold labels (asks only if people differ) -> labels/gold.jsonl
    python label.py report               how often people agree, and how often the LLM is right -> labels/report.md
    python label.py split                the LLM-labelled CVEs (gold left out) -> data/train.jsonl, data/validation.jsonl

The LLM and the people follow the same rules: docs/labeling-guide.md is sent to the LLM word for word.
Every command can be stopped at any time (Ctrl+C, or q) and continues where it stopped when run again.

Which LLM: DeepSeek (deepseek-flash) by default, or OpenAI (gpt-4.1-mini) with LLM_PROVIDER=openai, in .env or
on the command line. Each provider has its own label file and report, so their labels never mix.
"""
import argparse
import json
import os
import random
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from itertools import combinations
from pathlib import Path
from typing import Literal, get_args

from dotenv import load_dotenv
from pydantic import BaseModel, ValidationError
from sklearn.metrics import cohen_kappa_score, f1_score

load_dotenv()           # reads the API key, and LLM_PROVIDER if it is set, from the .env file

MAX_CHARS = 4000        # longer descriptions (long crash logs) are cut, to keep the cost low
GOLD_SIZE = 200         # how many CVEs the people label by hand
SEED = 42               # fixes which CVEs end up in the gold sample

GUIDE = Path("docs/labeling-guide.md")
RAW = Path("data/raw.jsonl")                 # made by collect.py
LABELS = Path("labels")                      # committed: the hand labels are work that cannot be redone by a script
GOLD_CVES = LABELS / "gold_cves.jsonl"     # the CVEs people label, with their full text
GOLD = LABELS / "gold.jsonl"

# The LLMs that can label. Both speak the OpenAI API, so the same `openai` package talks to both.
PROVIDERS = {
    "deepseek": {
        "model": "deepseek-flash",           # DeepSeek V4.1 Flash; its cheapest model (deepseek-chat was retired)
        "base_url": "https://api.deepseek.com",
        "key": "DEEPSEEK_API_KEY",
        "workers": 32,                       # DeepSeek allows 2,500 requests at once; 32 is plenty
        "labels": Path("data/llm_labels_deepseek.jsonl"),
        "report": LABELS / "report_deepseek.md",
    },
    "openai": {
        "model": "gpt-4.1-mini",             # follows the labeling guide better than gpt-4o-mini (see labels/report.md)
        "base_url": None,                    # the OpenAI default
        "key": "OPENAI_API_KEY",
        "workers": 8,
        "labels": Path("data/llm_labels.jsonl"),
        "report": LABELS / "report.md",
    },
}
PROVIDER = os.environ.get("LLM_PROVIDER", "deepseek").lower()
if PROVIDER not in PROVIDERS:
    raise SystemExit(f"LLM_PROVIDER must be one of {', '.join(PROVIDERS)}, not {PROVIDER!r}")
MODEL = PROVIDERS[PROVIDER]["model"]
WORKERS = PROVIDERS[PROVIDER]["workers"]    # requests sent to the API at the same time
LLM_LABELS = PROVIDERS[PROVIDER]["labels"]  # not committed: it can be rebuilt with `python label.py llm`
REPORT = PROVIDERS[PROVIDER]["report"]
TRAIN = Path("data/train.jsonl")             # for anyone who wants to train a model on the LLM labels
VALIDATION = Path("data/validation.jsonl")
VALIDATION_SHARE = 0.1


# The allowed values of each field (agent.py uses them too)
BugType = Literal["use-after-free", "out-of-bounds", "null-pointer", "uninitialized-memory", "memory-leak",
                  "race", "integer-overflow", "missing-check", "speculation", "other"]
Attacker = Literal["remote", "local-unprivileged", "local-privileged", "physical-device", "unclear"]
Impact = Literal["privilege-escalation", "memory-corruption", "information-leak", "denial-of-service",
                 "none", "unclear"]


class Labels(BaseModel):
    """The answer the LLM must give. OpenAI forces the reply into exactly this shape; DeepSeek cannot, so its reply
    is checked against it and asked again if it does not fit (see ask_deepseek)."""
    reason: str  # asked first, so the model explains before it decides; also helps us check its answers
    bug_type: BugType
    attacker: Attacker
    impact: Impact


# The three fields and their allowed values, read from the class above: {"bug_type": ("use-after-free", ...), ...}
FIELDS = {name: get_args(Labels.model_fields[name].annotation) for name in ("bug_type", "attacker", "impact")}


# ---------------------------------------------------------------------------------------------------------------
# Small helpers for JSON Lines files (one JSON object per line)
# ---------------------------------------------------------------------------------------------------------------

def read_jsonl(path):
    """All records in the file, or an empty list if the file does not exist yet."""
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def append_jsonl(path, record):
    """Add one record at the end of the file. Saving after every answer is what makes stopping safe."""
    path.parent.mkdir(exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def by_id(records):
    return {r["id"]: r for r in records}


def ids_in(path):
    """The CVE IDs already saved in a file, i.e. the work that is already done."""
    return {r["id"] for r in read_jsonl(path)}


# ---------------------------------------------------------------------------------------------------------------
# Command 1: the LLM labels every CVE
# ---------------------------------------------------------------------------------------------------------------

# DeepSeek has no way to force a JSON schema, only "some JSON". Its docs ask for the word "json" and an example in
# the prompt, so this is added after the guide. The guide itself is still sent word for word.
JSON_FORMAT = """

## Answer format

Answer with one JSON object and nothing else, with exactly these keys in this order:
{"reason": "<one or two sentences: what in the description decided each label>", "bug_type": "<value>",
 "attacker": "<value>", "impact": "<value>"}
Use only the values listed in the tables above. Example:
{"reason": "The text names out-of-bounds writes; a USB camera sends the frame descriptors; an out-of-bounds write
corrupts memory and no privileges are mentioned.", "bug_type": "out-of-bounds", "attacker": "physical-device",
 "impact": "memory-corruption"}
"""


def make_client():
    """An API client for the chosen provider. It waits and retries by itself on network errors and rate limits."""
    from openai import OpenAI
    settings = PROVIDERS[PROVIDER]
    key = os.environ.get(settings["key"])
    if not key:
        sys.exit(f"LLM_PROVIDER is {PROVIDER}: put {settings['key']}=... in the .env file (it is never committed).")
    return OpenAI(api_key=key, base_url=settings["base_url"], max_retries=5)


def ask_openai(client, description):
    reply = client.chat.completions.parse(
        model=MODEL,
        temperature=0,  # always pick the most likely answer, so a re-run gives (almost) the same labels
        messages=[{"role": "system", "content": GUIDE.read_text(encoding="utf-8")},
                  {"role": "user", "content": description}],
        response_format=Labels,
    )
    labels = reply.choices[0].message.parsed
    if labels is None:  # the model refused to answer
        raise ValueError(reply.choices[0].message.refusal)
    return labels


def ask_deepseek(client, description, tries=3):
    error = None
    for attempt in range(tries):
        reply = client.chat.completions.create(
            model=MODEL,
            # 0 = always the most likely answer. If that answer was not valid, asking again at 0 would most likely
            # give the same invalid answer, so the retries allow a little variation.
            temperature=0 if attempt == 0 else 0.5,
            max_tokens=800,  # a reason and three labels need ~150; the limit only stops a runaway reply
            response_format={"type": "json_object"},
            extra_body={"thinking": {"type": "disabled"}},  # deepseek-flash thinks by default: slower, dearer,
                                                            # and not needed to pick three labels
            messages=[{"role": "system", "content": GUIDE.read_text(encoding="utf-8") + JSON_FORMAT},
                      {"role": "user", "content": description}],
        )
        try:  # the docs warn the reply can be blank or cut off; both fail here and are asked again
            return Labels.model_validate_json(reply.choices[0].message.content or "")
        except ValidationError as invalid:
            error = invalid
    raise ValueError(f"no valid answer after {tries} tries: {error}")


def ask_llm(client, cve):
    """Send one CVE description to the LLM and return its labels as a record."""
    ask = ask_deepseek if PROVIDER == "deepseek" else ask_openai
    labels = ask(client, cve["description"][:MAX_CHARS])
    return {"id": cve["id"], **labels.model_dump(), "model": MODEL}


def label_with_llm(limit=None, gold_only=False):
    client = make_client()

    cves = gold_cves() if gold_only else read_jsonl(RAW)  # --gold: the same text the people saw
    done = ids_in(LLM_LABELS)
    todo = [cve for cve in cves if cve["id"] not in done][:limit]
    print(f"{len(done)} CVEs already labelled, {len(todo)} to go, with {MODEL}.")

    failed = 0
    with ThreadPoolExecutor(WORKERS) as pool:  # several requests at once: about an hour instead of six
        jobs = {pool.submit(ask_llm, client, cve): cve["id"] for cve in todo}
        for n, job in enumerate(as_completed(jobs), start=1):
            try:
                append_jsonl(LLM_LABELS, job.result())  # only this loop writes to the file, so no lock is needed
            except Exception as error:
                failed += 1
                print(f"  {jobs[job]} failed ({error}); it will be retried on the next run")
            if n % 100 == 0 or n == len(todo):
                print(f"  {n}/{len(todo)}")
    print(f"Done: {len(todo) - failed} labelled, {failed} failed -> {LLM_LABELS}")


# ---------------------------------------------------------------------------------------------------------------
# Command 2: one person labels the gold sample by hand
# ---------------------------------------------------------------------------------------------------------------

def gold_cves():
    """The CVEs that people label. Picked at random once and saved in the repo, text included.

    So everybody labels exactly the same text, even if NVD later changes or removes a CVE,
    and nobody needs to run collect.py to label.
    """
    if not GOLD_CVES.exists():
        all_cves = sorted(read_jsonl(RAW), key=lambda cve: cve["id"])
        for cve in sorted(random.Random(SEED).sample(all_cves, GOLD_SIZE), key=lambda cve: cve["id"]):
            append_jsonl(GOLD_CVES, cve)
    return read_jsonl(GOLD_CVES)


def show(cve, position):
    print("\n" + "=" * 100)
    print(f"[{position}]  {cve['id']}\n")
    print(cve["description"])
    print()


def choose(field, values):
    """Show the allowed values with numbers and return the one the person types."""
    print(f"{field}:  " + "   ".join(f"{i}) {value}" for i, value in enumerate(values, start=1)))
    while True:
        answer = input(f"{field} [1-{len(values)}, q = quit] > ").strip().lower()
        if answer == "q":
            sys.exit("Saved. Run the same command again to continue.")
        if answer.isdigit() and 1 <= int(answer) <= len(values):
            return values[int(answer) - 1]


def label_by_hand(name):
    path = LABELS / f"human_{name}.jsonl"
    done = ids_in(path)
    todo = [cve for cve in gold_cves() if cve["id"] not in done]
    print(f"{name}: {len(done)} done, {len(todo)} to go. Read docs/labeling-guide.md first.")

    for n, cve in enumerate(todo, start=len(done) + 1):
        show(cve, f"{n}/{GOLD_SIZE}")
        while True:
            record = {"id": cve["id"]}
            for field, values in FIELDS.items():
                record[field] = choose(field, values)
            if input("Enter = save, r = redo this CVE > ").strip().lower() != "r":
                break
        append_jsonl(path, record)
    print(f"All {GOLD_SIZE} CVEs labelled -> {path}")


# ---------------------------------------------------------------------------------------------------------------
# Command 3: settle the disagreements -> the final gold labels
# ---------------------------------------------------------------------------------------------------------------

def read_humans():
    """{"ana": {cve_id: record, ...}, "bogdan": {...}}, one entry per labels/human_*.jsonl file."""
    return {path.stem.removeprefix("human_"): by_id(read_jsonl(path)) for path in sorted(LABELS.glob("human_*.jsonl"))}


def resolve():
    humans = read_humans()
    if not humans:
        sys.exit("Nobody has labelled the gold sample yet (python label.py human --name ...).")
    done = ids_in(GOLD)

    for cve in gold_cves():
        cve_id = cve["id"]
        if cve_id in done or not all(cve_id in labels for labels in humans.values()):
            continue  # already settled, or not everybody has labelled it yet
        record = {"id": cve_id}
        disputed = []
        for field in FIELDS:
            answers = {labels[cve_id][field] for labels in humans.values()}  # a set: each different answer once
            if len(answers) == 1:
                record[field] = answers.pop()  # everybody gave the same answer: keep it
            else:
                disputed.append(field)

        if disputed:
            show(cve, "people disagree")
            for field in disputed:
                print("  " + ",  ".join(f"{name}: {labels[cve_id][field]}" for name, labels in humans.items()))
                record[field] = choose(field, FIELDS[field])  # the team discusses and types the final answer
        append_jsonl(GOLD, record)
    print(f"{len(read_jsonl(GOLD))} gold labels -> {GOLD}")


# ---------------------------------------------------------------------------------------------------------------
# Command 4: the report
# ---------------------------------------------------------------------------------------------------------------

def agreement(a, b, field):
    """Compare two sets of labels on the CVEs they share: (how many, share identical, Cohen's kappa, macro-F1).

    Kappa is the share of identical answers corrected for agreement by chance: 1 = perfect, 0 = no better than chance.
    Macro-F1 treats `a` as the right answer and averages the F1 of every value, so rare values count as much as common ones.
    """
    shared = sorted(set(a) & set(b))
    if not shared:
        return 0, float("nan"), float("nan"), float("nan")
    x = [a[i][field] for i in shared]
    y = [b[i][field] for i in shared]
    same = sum(p == q for p, q in zip(x, y)) / len(shared)
    return len(shared), same, cohen_kappa_score(x, y), f1_score(x, y, average="macro", zero_division=0)


def report():
    humans, gold, llm = read_humans(), by_id(read_jsonl(GOLD)), by_id(read_jsonl(LLM_LABELS))
    lines = ["# Label report", "", "Made by `python label.py report`. Rules: [labeling guide](../docs/labeling-guide.md).", ""]

    lines += ["## 1. Do people agree with each other?", "",
              "| people | field | CVEs | identical | kappa |", "|---|---|---|---|---|"]
    for (name_a, a), (name_b, b) in combinations(humans.items(), 2):
        for field in FIELDS:
            n, same, kappa, _ = agreement(a, b, field)
            lines.append(f"| {name_a} vs {name_b} | {field} | {n} | {same:.0%} | {kappa:.2f} |")

    lines += ["", f"## 2. Is the LLM ({MODEL}) right? (compared with the gold labels)", "",
              "| field | CVEs | correct | kappa | macro-F1 |", "|---|---|---|---|---|"]
    for field in FIELDS:
        n, same, kappa, f1 = agreement(gold, llm, field)
        lines.append(f"| {field} | {n} | {same:.0%} | {kappa:.2f} | {f1:.2f} |")

    lines += ["", "## 3. Where the LLM is wrong", "", "| CVE | field | gold | LLM | LLM's reason |", "|---|---|---|---|---|"]
    for cve_id in sorted(set(gold) & set(llm)):
        for field in FIELDS:
            if gold[cve_id][field] != llm[cve_id][field]:
                reason = llm[cve_id]["reason"].replace("|", "/").replace("\n", " ")
                lines.append(f"| {cve_id} | {field} | {gold[cve_id][field]} | {llm[cve_id][field]} | {reason} |")

    lines += ["", f"## 4. LLM labels over the whole dataset ({len(llm)} CVEs)", ""]
    for field in FIELDS:
        counts = Counter(record[field] for record in llm.values())
        lines += [f"**{field}**: " + ", ".join(f"{value} {counts[value]}" for value in FIELDS[field]), ""]

    LABELS.mkdir(exist_ok=True)
    REPORT.write_text("\n".join(lines), encoding="utf-8")
    print(f"Report -> {REPORT} (open it in VS Code: right click > Open Preview)")


# ---------------------------------------------------------------------------------------------------------------
# Command 5: train / validation files, for anyone who wants to train a model (the test split is labels/gold.jsonl)
# ---------------------------------------------------------------------------------------------------------------

def split():
    gold, labels = ids_in(GOLD), by_id(read_jsonl(LLM_LABELS))
    cves = [{**cve, **labels[cve["id"]]} for cve in read_jsonl(RAW) if cve["id"] not in gold]  # the test set stays out
    # Split by description, not by CVE: CVEs with the very same text always land in the same file (no leakage)
    texts = sorted({cve["description"] for cve in cves})
    validation = set(random.Random(SEED).sample(texts, round(len(texts) * VALIDATION_SHARE)))
    for path, keep in ((TRAIN, False), (VALIDATION, True)):
        part = [cve for cve in cves if (cve["description"] in validation) == keep]
        path.write_text("".join(json.dumps(cve) + "\n" for cve in part), encoding="utf-8")
        print(f"{len(part)} CVEs -> {path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["llm", "human", "resolve", "report", "split"])
    parser.add_argument("--name", help="your first name, for `human` (e.g. --name ana)")
    parser.add_argument("--limit", type=int, help="for `llm`: label only this many CVEs (to try it out)")
    parser.add_argument("--gold", action="store_true", help="for `llm`: label only the gold sample")
    args = parser.parse_args()

    if args.command == "llm":
        label_with_llm(args.limit, args.gold)
    elif args.command == "human":
        if not args.name:
            parser.error("human needs --name, e.g. python label.py human --name ana")
        label_by_hand(args.name.lower())
    elif args.command == "resolve":
        resolve()
    elif args.command == "report":
        report()
    else:
        split()
