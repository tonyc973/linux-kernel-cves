"""Ask questions about our Linux kernel CVEs in plain English: a minimal tool-calling loop.

    python agent.py "Which remote bugs lead to memory corruption?"     (or use the web page: python server.py)

The 24,000 CVEs do not fit in a prompt, so the LLM does not read them. Instead it gets two tools:
    search_cves   filter the CVEs (by label, text, year, exploited) and count them
    get_cve       everything we know about one CVE
The loop: the LLM asks for a tool -> this script runs it on our local files -> sends back the result -> repeat,
until the LLM has enough and writes its answer.
"""
import json
import sys
from collections import Counter
from typing import Literal

from pydantic import BaseModel, Field

from label import GOLD, LLM_LABELS, RAW, Attacker, BugType, Impact, by_id, read_jsonl

AGENT_MODEL = "gpt-4o-mini"  # cheap, and good enough to pick tools and filters
MAX_STEPS = 10  # most questions need 1-3 tool calls; this only stops a model that loops forever

SYSTEM = """You answer questions about Linux kernel CVEs from NVD. Use the tools to look things up; never invent
CVE IDs or numbers. Cite the CVE IDs you rely on. If a search finds more CVEs than it shows, say how many there are.
The labels bug_type, attacker and impact were made by an LLM. Checked on 200 CVEs, about 12% of bug_type,
43% of attacker and 18% of impact labels are wrong: say so when an answer depends on them."""


# ---------------------------------------------------------------------------------------------------------------
# The data: every CVE with its labels (gold labels, checked by a person, win over LLM labels)
# ---------------------------------------------------------------------------------------------------------------

def load_cves():
    labels = by_id(read_jsonl(LLM_LABELS)) | by_id(read_jsonl(GOLD))  # | : the right side wins
    cves = []
    for cve in read_jsonl(RAW):
        found = labels.get(cve["id"], {})
        for field in ("bug_type", "attacker", "impact"):
            cve[field] = found.get(field)  # None if this CVE is not labelled yet
        cves.append(cve)
    return cves


# ---------------------------------------------------------------------------------------------------------------
# The tools. Each class says which arguments the LLM may give; the function below it does the work.
# ---------------------------------------------------------------------------------------------------------------

class SearchCves(BaseModel):
    """Find CVEs that match all the given filters (leave a filter empty to ignore it). Returns how many match,
    the newest ones, and optionally how the matches are spread over one field."""
    why: str = Field(description="one short sentence: what you look up with this call, and why")
    text: str | None = Field(description="word that must appear in the description, e.g. 'wifi', "
                                         "'netfilter', 'ext4'; case does not matter")
    bug_type: BugType | None
    attacker: Attacker | None
    impact: Impact | None
    year: int | None = Field(description="year the CVE was published")
    exploited: bool | None = Field(description="true: CISA says it is exploited (public proof of concept or "
                                               "active attacks); false: CISA says it is not")
    max_nvd_cvss: float | None = Field(description="only CVEs whose NVD CVSS score is at most this (0-10)")
    count_by: Literal["subsystem", "year", "source", "bug_type", "attacker", "impact"] | None = Field(
        description="also count the matching CVEs by this field (top 15 values; CVEs with no value are left out)")
    limit: int = Field(description="how many CVEs to show, at most 50; use 5-10 when the user asks which CVEs, "
                                   "0 only when the user asks just for a number")


def search_cves(cves, text, bug_type, attacker, impact, year, exploited, max_nvd_cvss, count_by, limit):
    def matches(cve):
        verdict = cve["exploitation"]  # None when CISA gave no verdict: we do not know, so it never matches
        return ((text is None or text.lower() in cve["description"].lower())  # the title is inside the description
                and (bug_type is None or cve["bug_type"] == bug_type)
                and (attacker is None or cve["attacker"] == attacker)
                and (impact is None or cve["impact"] == impact)
                and (year is None or cve["published"].startswith(str(year)))
                and (exploited is None or (verdict is not None and (verdict != "none") == exploited))
                and (max_nvd_cvss is None or cve["cvss"].get("NVD", 99) <= max_nvd_cvss))  # no NVD score: no match

    found = sorted(filter(matches, cves), key=lambda cve: cve["published"], reverse=True)
    result = {"total": len(found), "shown": [short(cve) for cve in found[:min(limit, 50)]]}
    if count_by:
        key = (lambda cve: cve["published"][:4]) if count_by == "year" else (lambda cve: cve[count_by])
        result["counts"] = Counter(value for value in map(key, found) if value).most_common(15)  # skip unknown
    return result


def short(cve):
    """A one-line view of a CVE, so that 50 of them still fit easily in the LLM's context."""
    return {"id": cve["id"], "published": cve["published"], "summary": (cve["title"] or cve["description"])[:150],
            "bug_type": cve["bug_type"], "attacker": cve["attacker"], "impact": cve["impact"],
            "cvss": cve["cvss"], "exploitation": cve["exploitation"]}


class GetCve(BaseModel):
    """Everything we know about one CVE: full description, labels, scores and links to the fix commits."""
    why: str = Field(description="one short sentence: what you look up with this call, and why")
    id: str = Field(description="CVE ID, e.g. CVE-2024-53104")


def get_cve(cves, id):
    for cve in cves:
        if cve["id"] == id.strip().upper():
            return {**cve, "fix_commits": [f"https://git.kernel.org/stable/c/{c}" for c in cve["fix_commits"]]}
    return {"error": f"{id} is not in our dataset"}


TOOLS = {"search_cves": (SearchCves, search_cves), "get_cve": (GetCve, get_cve)}


def run_tool(cves, name, arguments):
    """Run the tool the LLM asked for. The arguments arrive as a JSON string."""
    schema, function = TOOLS[name]
    return function(cves, **schema.model_validate_json(arguments).model_dump(exclude={"why"}))


# ---------------------------------------------------------------------------------------------------------------
# The loop
# ---------------------------------------------------------------------------------------------------------------

def ask(client, cves, question):
    """Answer the question step by step. Yields one event per step, so the caller can show what happens:
    {"type": "llm", ...}, {"type": "thinking", ...}, {"type": "tool_call", ...}, {"type": "tool_result", ...},
    and last {"type": "answer", ...}."""
    from openai import pydantic_function_tool

    tools = [pydantic_function_tool(schema, name=name) for name, (schema, _) in TOOLS.items()]
    messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": question}]
    for step in range(1, MAX_STEPS + 1):
        yield {"type": "llm", "step": step, "model": AGENT_MODEL, "messages": len(messages)}
        message = client.chat.completions.create(model=AGENT_MODEL, messages=messages, tools=tools).choices[0].message
        if not message.tool_calls:  # no more tools wanted: this is the answer
            yield {"type": "answer", "text": message.content}
            return
        messages.append(message)
        for call in message.tool_calls:
            name, arguments = call.function.name, call.function.arguments
            shown = json.loads(arguments)
            yield {"type": "thinking", "text": shown.pop("why")}  # the model's reason for this call
            yield {"type": "tool_call", "name": name, "arguments": shown}
            result = run_tool(cves, name, arguments)
            yield {"type": "tool_result", "name": name, "result": result}
            messages.append({"role": "tool", "tool_call_id": call.id, "content": json.dumps(result)})
    yield {"type": "answer", "text": f"Stopped after {MAX_STEPS} steps without an answer."}


if __name__ == "__main__":
    from dotenv import load_dotenv
    from openai import OpenAI

    if len(sys.argv) != 2:
        sys.exit(__doc__)
    load_dotenv()  # reads OPENAI_API_KEY from the .env file
    for event in ask(OpenAI(max_retries=5), load_cves(), sys.argv[1]):
        if event["type"] == "tool_call":  # show which tools the model uses
            print(f"  [tool] {event['name']} {json.dumps(event['arguments'])}")
        elif event["type"] == "answer":
            print(event["text"])
