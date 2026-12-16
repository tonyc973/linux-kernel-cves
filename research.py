"""Label CVEs by what is true about the bug, letting DeepSeek look things up first -> data/llm_labels_deepseek_research.jsonl

`label.py llm` gives the LLM only the CVE description, as the labelling guide asks. That is often not enough to know
who can trigger a bug: the description says "fix a NULL dereference in foo_ioctl" and not who may call that ioctl.
Here the LLM can call three tools before it answers:
    fix_commit(commit)               the diff of a fix commit (from the GitHub mirror of the kernel tree)
    kernel_source(path, commit, pattern)  lines of a kernel source file that match a pattern, with context
    nvd_entry()                      the CVE's CVSS vectors and CWEs from NVD

Use:  python research.py IDS_FILE [--thinking]
IDS_FILE holds one CVE id per line, which must be in labels/gold_cves.jsonl or data/raw.jsonl. Only DeepSeek is
supported. It costs more per CVE than `label.py llm` (every tool answer is input), so it is meant for a sample.
"""
import json
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

from pydantic import ValidationError

import label

OUT = Path("data/llm_labels_deepseek_research.jsonl")
MAX_TOOL_ROUNDS = 6        # rounds of tool calls before the LLM must answer
DIFF_CHARS = 12000         # a long diff is cut; the start (message and first hunks) matters most
SOURCE_CHARS = 6000
CONTEXT_LINES = 12
MIRRORS = ("https://github.com/gregkh/linux", "https://github.com/torvalds/linux")  # git.kernel.org blocks scripts
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
NVD_GAP = 6.5              # NVD allows 5 requests per 30 seconds without a key
WORKERS = 8

RESEARCH = """

## Research mode

This time the rule "use only the description" does NOT apply. Label what is actually true about the bug, using the
definitions above. Before answering you may call the tools: the fix commit's diff, lines of kernel source, and the
NVD entry. Look things up only when the description leaves a label open, most often `attacker`: find who can reach
the code that was fixed (a syscall, ioctl, socket or file any user can use; a path that needs real root or a
capability in the initial namespace; network packets; a device). Keep `unclear` only if it still cannot be known,
for example when the bug is reached only through a failed allocation, a probe error path or a hardware fault. Use at
most 4 tool calls. In "reason", name the fact that decided `attacker`. Then answer with the JSON object only.
"""

TOOLS = [
    {"type": "function", "function": {
        "name": "fix_commit",
        "description": "The diff (with the commit message) of a Linux kernel commit, as a patch. Long diffs are cut.",
        "parameters": {"type": "object", "properties": {
            "commit": {"type": "string", "description": "the commit hash, 7 to 40 hex characters"}},
            "required": ["commit"]}}},
    {"type": "function", "function": {
        "name": "kernel_source",
        "description": "Lines of a kernel source file at a given commit that match a regular expression, each with "
                       f"{CONTEXT_LINES} lines of context. Use it to see who calls a function, a permission check, "
                       "or the file mode of a sysfs/debugfs/proc entry.",
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string", "description": "path in the kernel tree, e.g. net/rds/send.c"},
            "commit": {"type": "string", "description": "a commit hash (usually the fix commit) or a release tag such as v6.1"},
            "pattern": {"type": "string", "description": "a Python regular expression, e.g. capable\\(|foo_ioctl"}},
            "required": ["path", "commit", "pattern"]}}},
    {"type": "function", "function": {
        "name": "nvd_entry",
        "description": "This CVE's CVSS vectors (NVD's and other scorers') and CWE ids from NVD.",
        "parameters": {"type": "object", "properties": {}}}},
]

REF = r"[0-9a-f]{7,40}|v\d+\.\d+(\.\d+)?(-rc\d+)?"   # a commit hash or a release tag
_nvd_lock = threading.Lock()
_nvd_last = [0.0]


def fetch(url, limit):
    """The text at a URL, cut to `limit` characters, or an error message the LLM can read."""
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "cve-labeller"}),
                                    timeout=30) as reply:
            return reply.read(limit * 4).decode("utf-8", "replace")[:limit]
    except (urllib.error.URLError, TimeoutError) as error:
        return f"error: {error}"


def fix_commit(commit):
    if not re.fullmatch(REF, commit or ""):
        return "error: not a commit hash"
    for mirror in MIRRORS:
        text = fetch(f"{mirror}/commit/{commit}.patch", DIFF_CHARS)
        if not text.startswith("error"):
            return text
    return text


def kernel_source(path, commit, pattern):
    if not re.fullmatch(REF, commit or "") or not re.fullmatch(r"[\w./+-]+", path or "") \
            or ".." in path:
        return "error: bad commit or path"
    try:
        wanted = re.compile(pattern)
    except re.error as error:
        return f"error: bad pattern: {error}"
    text = fetch(f"https://raw.githubusercontent.com/{MIRRORS[0].split('github.com/')[1]}/{commit}/{path}", 2_000_000)
    if text.startswith("error"):
        return text
    lines = text.splitlines()
    hits = [i for i, line in enumerate(lines) if wanted.search(line)]
    if not hits:
        return f"no line of {path} matches {pattern!r} ({len(lines)} lines)"
    keep = sorted({j for i in hits for j in range(max(0, i - CONTEXT_LINES), min(len(lines), i + CONTEXT_LINES + 1))})
    out, previous = [], None
    for j in keep:
        if previous is not None and j != previous + 1:
            out.append("...")
        out.append(f"{j + 1}: {lines[j]}")
        previous = j
    return "\n".join(out)[:SOURCE_CHARS]


def nvd_entry(cve_id):
    with _nvd_lock:  # one request at a time, NVD_GAP seconds apart
        time.sleep(max(0.0, _nvd_last[0] + NVD_GAP - time.monotonic()))
        text = fetch(NVD + cve_id, 400_000)
        _nvd_last[0] = time.monotonic()
    try:
        cve = json.loads(text)["vulnerabilities"][0]["cve"]
    except (ValueError, KeyError, IndexError):
        return f"error: no NVD entry ({text[:100]})"
    vectors = [f"{m.get('source')}: {m['cvssData']['vectorString']}"
               for metrics in cve.get("metrics", {}).values() for m in metrics
               if m.get("cvssData", {}).get("vectorString")]
    cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w["description"]})
    return json.dumps({"cvss": vectors, "cwes": cwes})


def run_tool(call, cve_id):
    """Run one tool call. Any failure goes back to the LLM as text, so it can try something else."""
    try:
        return _run_tool(call, cve_id)
    except Exception as error:
        return f"error: {type(error).__name__}: {error}"


def _run_tool(call, cve_id):
    try:
        args = json.loads(call.function.arguments or "{}")
    except ValueError:
        return "error: the arguments are not JSON"
    name = call.function.name
    if name == "fix_commit":
        return fix_commit(args.get("commit", ""))
    if name == "kernel_source":
        return kernel_source(args.get("path", ""), args.get("commit", ""), args.get("pattern", ""))
    if name == "nvd_entry":
        return nvd_entry(cve_id)
    return f"error: no tool named {name}"


def first_json(text):
    """The JSON object in a reply, even if the model wrapped it in a code fence or a sentence."""
    match = re.search(r"\{.*\}", text or "", re.S)
    return match.group(0) if match else ""


def research(client, cve, system, thinking=False):
    """Let the LLM look things up, then label one CVE. Returns the record and the tokens used."""
    fixes = ", ".join(cve.get("fix_commits") or []) or "none listed"
    messages = [{"role": "system", "content": system},
                {"role": "user", "content": f"{cve['id']}\nFix commits: {fixes}\n\n{cve['description'][:label.MAX_CHARS]}"}]
    used, calls = Counter(), []
    extra = {"thinking": {"type": "enabled" if thinking else "disabled"}}
    for _ in range(MAX_TOOL_ROUNDS):
        reply = client.chat.completions.create(model=label.MODEL, messages=messages, tools=TOOLS,
                                               max_tokens=4000 if thinking else 1000, extra_body=extra,
                                               **({} if thinking else {"temperature": 0}))
        used += label.tokens_used(reply)
        message = reply.choices[0].message
        if not message.tool_calls:
            break
        turn = {"role": "assistant", "content": message.content or "",
                "tool_calls": [c.model_dump(include={"id", "type", "function"}) for c in message.tool_calls]}
        if thinking and getattr(message, "reasoning_content", None):
            turn["reasoning_content"] = message.reasoning_content
        messages.append(turn)
        for call in message.tool_calls:
            calls.append({"tool": call.function.name, "args": call.function.arguments})
            messages.append({"role": "tool", "tool_call_id": call.id, "content": run_tool(call, cve["id"])})
    else:
        message = None
    try:
        labels = label.Labels.model_validate_json(first_json(message and message.content))
    except ValidationError:  # no answer yet, or not valid: ask for the JSON alone, without tools
        messages.append({"role": "user", "content": "Now answer with the JSON object only."})
        reply = client.chat.completions.create(model=label.MODEL, messages=messages, max_tokens=800,
                                               response_format={"type": "json_object"},
                                               extra_body={"thinking": {"type": "disabled"}}, temperature=0)
        used += label.tokens_used(reply)
        labels = label.Labels.model_validate_json(reply.choices[0].message.content or "")
    mode = "research+thinking" if thinking else "research"
    return {"id": cve["id"], **labels.model_dump(), "model": label.MODEL, "mode": mode, "tool_calls": calls,
            "tokens": dict(used)}, used


def main(ids_file, thinking=False):
    if label.PROVIDER != "deepseek":
        sys.exit("research.py only supports DeepSeek (LLM_PROVIDER=deepseek)")
    ids = [line.strip() for line in Path(ids_file).read_text().splitlines() if line.strip()]
    known = label.by_id(label.read_jsonl(label.GOLD_CVES))
    if any(i not in known for i in ids):
        known.update(label.by_id(label.read_jsonl(label.RAW)))
    mode = "research+thinking" if thinking else "research"
    done = {r["id"] for r in label.read_jsonl(OUT) if r.get("mode") == mode} if OUT.exists() else set()
    todo = [known[i] for i in ids if i not in done]
    client, system = label.make_client(), label.system_prompt() + RESEARCH
    total, failed = Counter(), 0
    with ThreadPoolExecutor(WORKERS) as pool:
        jobs = {pool.submit(research, client, cve, system, thinking): cve["id"] for cve in todo}
        for n, job in enumerate(as_completed(jobs), 1):
            try:
                record, used = job.result()
            except Exception as error:  # one bad CVE must not stop the rest; rerun to retry it
                failed += 1
                print(f"  {jobs[job]} failed: {error}")
                continue
            total += used
            label.append_jsonl(OUT, record)
            print(f"  {n}/{len(todo)} {record['id']}: {len(record['tool_calls'])} tool calls -> {record['attacker']}")
    price = label.cost(total, label.PROVIDERS["deepseek"]["prices"], label.is_peak(datetime.now(timezone.utc)))
    print(f"Done: {len(todo) - failed} labelled, {failed} failed -> {OUT}")
    print(f"Tokens: {total['cached']:,} cached + {total['uncached']:,} uncached input, {total['output']:,} output;"
          f" about ${price:.4f}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1], "--thinking" in sys.argv[2:])
