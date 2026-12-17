"""Plan-and-execute vulnerability hunting pipeline.

Fixed orchestration (small models are unreliable at free-form tool calling):

  1. scan      language detection + pattern scanner -> sink/source signals
  2. triage    LLM proposes candidate vulnerabilities (line, CWE hypothesis)
  3. retrieve  for each candidate: CWE card by ID + hybrid KB search (CWE/CVE/lang)
  4. analyze   LLM judges the candidate with the retrieved knowledge -> finding JSON
  5. verify    adversarial LLM pass: is the input attacker-controlled and unprotected?
  6. report    deduplicate, rank, write Markdown + JSON
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from .kb import Index
from .ollama import Ollama, OllamaError
from .scanner import EXT_LANG, LANG_NAME, Signal, detect_language, scan, summarize

NUM_CTX = 8192
MAX_FILE_LINES = 320       # larger files are analyzed in windows around signals
WINDOW = 60
MAX_CANDIDATES = 4
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

# ------------------------------------------------------------------ JSON schemas
TRIAGE_SCHEMA = {
    "type": "object",
    "properties": {
        "candidates": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "line": {"type": "integer"},
                    "cwe": {"type": "string"},
                    "sink": {"type": "string"},
                    "source": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["line", "cwe", "sink", "source", "reason"],
            },
        }
    },
    "required": ["candidates"],
}

FINDING_SCHEMA = {
    "type": "object",
    "properties": {
        "vulnerable": {"type": "boolean"},
        "cwe": {"type": "string"},
        "cwe_name": {"type": "string"},
        "title": {"type": "string"},
        "line": {"type": "integer"},
        "function": {"type": "string"},
        "source": {"type": "string"},
        "sink": {"type": "string"},
        "root_cause": {"type": "string"},
        "attack_scenario": {"type": "string"},
        "similar_cve": {"type": "string"},
        "severity": {"type": "string", "enum": ["Critical", "High", "Medium", "Low"]},
        "fix": {"type": "string"},
        "confidence": {"type": "string", "enum": ["High", "Medium", "Low"]},
    },
    "required": ["vulnerable", "cwe", "cwe_name", "title", "line", "function", "source", "sink", "root_cause",
                 "attack_scenario", "similar_cve", "severity", "fix", "confidence"],
}

VERIFY_SCHEMA = {
    "type": "object",
    "properties": {
        "input_attacker_controlled": {"type": "boolean"},
        "reaches_sink": {"type": "boolean"},
        "adequately_protected": {"type": "boolean"},
        "verdict": {"type": "string", "enum": ["confirmed", "rejected"]},
        "reason": {"type": "string"},
    },
    "required": ["input_attacker_controlled", "reaches_sink", "adequately_protected", "verdict", "reason"],
}

# ------------------------------------------------------------------ prompts
SYSTEM = (
    "You are VulnHunter, an expert source code security auditor. You find exploitable vulnerabilities, "
    "including previously unknown ones, by tracing attacker-controlled data (sources) to dangerous "
    "operations (sinks) and checking whether validation is missing or incomplete. You also detect missing "
    "security logic (authentication, authorization, signature checks). You are precise: you do not report "
    "safe code, and you always use the line numbers shown at the left of the code. Answer only with JSON."
)

CODE_HEADER = """Language: {lang}
File: {name}

Code:
{code}
"""

TRIAGE_PROMPT = CODE_HEADER + """
Pattern scanner signals (hints only; may contain false alarms and may miss issues):
{signals}

Task: list up to {max_c} candidate security vulnerabilities in this code, most severe first. For each give the
line of the dangerous operation (sink), a CWE hypothesis (most specific CWE ID, e.g. CWE-121 not CWE-119),
the sink, the attacker-controlled source, and a reason of at most 15 words. Include missing authorization/authentication
or logic flaws if present. If the code is clearly safe, return an empty list."""

ANALYZE_PROMPT = """Reference knowledge retrieved from the vulnerability knowledge base:
<knowledge>
{knowledge}
</knowledge>

""" + CODE_HEADER + """
Candidate to evaluate: line {line}, hypothesis {cwe}: {reason}
(sink: {sink}; source: {source})

Task: decide whether this candidate is a real, exploitable vulnerability. Use the knowledge above to pick the most
specific correct CWE (it may differ from the hypothesis) and to recognize known CVE patterns. Set vulnerable=false if
the input is not attacker-controlled or is properly validated/escaped/bounded before the sink. If vulnerable, give the
exact line of the sink, the enclosing function, root cause, a high-level attack scenario (no exploit code), the
known CVE from the knowledge whose root cause is genuinely the same (otherwise "none"; do not force a match),
severity, and a concrete code-level fix. Prefer a specific weakness (e.g. CWE-78, CWE-121, CWE-134) over generic
ones such as CWE-20 "Improper Input Validation". Be brief: root_cause, attack_scenario and fix at most two short
sentences each."""

VERIFY_PROMPT = """Language: {lang}
Code:
{code}

Reported finding: {cwe} ({cwe_name}) at line {line}: {root_cause}
Source: {source}
Sink: {sink}

You are a skeptical reviewer checking this finding for false positives. Answer carefully:
1. Can an attacker (remote user, local user of a privileged program, or the provider of a file/packet/argument)
   control the data at the source? A logged-in ordinary user can be the attacker, and data that users stored
   earlier (database rows, saved URLs, uploaded files) is attacker-controlled.
2. Does that data actually reach the sink at line {line} on some execution path?
3. Is it adequately protected before the sink (complete allow-list validation, correct bounds check, proper
   escaping/parameterization, canonical path check)? Partial or bypassable checks are NOT adequate.
verdict = "confirmed" if 1 and 2 are true and 3 is false; otherwise "rejected". Keep the reason to one sentence."""

VERIFY_PROPERTY_PROMPT = """Language: {lang}
Code:
{code}

Reported finding: {cwe} ({cwe_name}) at line {line}: {root_cause}

You are a skeptical reviewer checking this finding for false positives. This kind of weakness is a missing or weak
security property (predictable random values, hard-coded secrets, weak cryptography, missing authentication,
authorization or ownership checks), not attacker data flowing into a sink. Answer carefully:
1. input_attacker_controlled: would an attacker gain something from the weakness at line {line} (guess a token,
   password-reset code, session id or key; use a secret; read or change another user's object or an admin action)?
2. reaches_sink: is the weak behaviour really in the code shown (e.g. math/rand, random, Math.random or a time seed
   used for that value; the query or handler does not restrict the object to its owner; the key is a constant)?
3. adequately_protected: is it compensated in the code shown (a cryptographic RNG is what is actually used for
   that value; the ownership or role check is done elsewhere on this path)? A login check or authentication
   decorator only proves who the user is: it is NOT an ownership check.
verdict = "confirmed" if 1 and 2 are true and 3 is false; otherwise "rejected". Keep the reason to one sentence."""

RANDOM_CWES = {"CWE-330", "CWE-338", "CWE-331", "CWE-335", "CWE-337", "CWE-340"}

# Weakness classes judged by the property prompt above.
PROPERTY_CWES = {"CWE-330", "CWE-331", "CWE-335", "CWE-336", "CWE-337", "CWE-338", "CWE-340", "CWE-341", "CWE-342",
                 "CWE-343", "CWE-640", "CWE-798", "CWE-321", "CWE-259", "CWE-327", "CWE-328", "CWE-916"}
# (authorization findings stay with the data-flow prompt: in tests the property prompt let a login decorator
#  count as an ownership check)


# ------------------------------------------------------------------ helpers
@dataclass
class FileReport:
    path: str
    language: str
    lines: int
    signals: int
    findings: list[dict] = field(default_factory=list)
    rejected: list[dict] = field(default_factory=list)
    seconds: float = 0.0
    error: str | None = None
    llm: dict = field(default_factory=dict)   # per step: calls, prompt/gen tokens and seconds


def numbered(code_lines: list[str], start: int = 1) -> str:
    return "\n".join(f"{i:4d} | {ln}" for i, ln in enumerate(code_lines, start))


def windows(code_lines: list[str], signals: list[Signal]) -> list[tuple[int, int]]:
    """Return 1-based inclusive line ranges to analyze."""
    n = len(code_lines)
    if n <= MAX_FILE_LINES:
        return [(1, n)]
    sink_lines = sorted({s.line for s in signals if s.is_sink}) or list(range(1, n + 1, WINDOW * 2))
    ranges: list[list[int]] = []
    for ln in sink_lines:
        a, b = max(1, ln - WINDOW), min(n, ln + WINDOW)
        if ranges and a <= ranges[-1][1] + 5:
            ranges[-1][1] = max(ranges[-1][1], b)
        else:
            ranges.append([a, b])
    # keep windows bounded so prompts stay small
    out = []
    for a, b in ranges:
        while b - a + 1 > MAX_FILE_LINES:
            out.append((a, a + MAX_FILE_LINES - 1))
            a += MAX_FILE_LINES - 20
        out.append((a, b))
    return out


def norm_cwe(s: str) -> str:
    m = re.search(r"(\d{1,4})", s or "")
    return f"CWE-{m.group(1)}" if m else (s or "").strip()


def _int(x) -> int:
    try:
        return int(x or 0)
    except (TypeError, ValueError):
        return 0


def merge_candidates(cands: list[dict]) -> list[dict]:
    """Keep one candidate per sink: candidates on the same or an adjacent line are one root cause
    (the final dedupe merges them anyway), so analyzing them twice only costs time."""
    kept: list[dict] = []
    for c in cands:
        try:
            ln = int(c.get("line") or 0)
        except (TypeError, ValueError):
            ln = 0
        if any(abs(ln - int(k.get("line") or 0)) <= 1 for k in kept):
            continue
        kept.append(c)
    return kept


# Narrow variants the small model sometimes picks from the knowledge base; report the base weakness instead
# (e.g. CWE-40 "UNC share path traversal" for an ordinary ../ traversal in Java).
PARENT_CWE = {**{f"CWE-{i}": "CWE-22" for i in range(24, 36)}, **{f"CWE-{i}": "CWE-22" for i in range(37, 41)},
              **{f"CWE-{i}": "CWE-79" for i in range(80, 88)}}

_FMT_POS = {"printf": 0, "vprintf": 0, "fprintf": 1, "vfprintf": 1, "dprintf": 1, "sprintf": 1, "vsprintf": 1,
            "syslog": 1, "snprintf": 2, "vsnprintf": 2}
_FMT_CALL = re.compile(r"\b(" + "|".join(_FMT_POS) + r")\s*\(")


def literal_format(code_lines: list[str], line: int) -> bool:
    """True when every printf-family call on the line (or the next one) has a string-literal format."""
    for ln in (line, line + 1):
        if not 1 <= ln <= len(code_lines):
            continue
        text = code_lines[ln - 1]
        calls = list(_FMT_CALL.finditer(text))
        if not calls:
            continue
        for m in calls:
            args, depth, cur = [], 0, ""
            for ch in text[m.end():]:
                if ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    if depth == 0:
                        break
                    depth -= 1
                if ch == "," and depth == 0:
                    args.append(cur.strip()); cur = ""
                else:
                    cur += ch
            args.append(cur.strip())
            pos = _FMT_POS[m.group(1)]
            if pos >= len(args) or not args[pos].startswith('"'):
                return False
        return True
    return False


# Sink classes where the scanner is precise enough that a sink the triage overlooked deserves one analysis call.
BACKFILL_ORDER = ["CWE-502", "CWE-78", "CWE-89", "CWE-1336", "CWE-917", "CWE-94", "CWE-611", "CWE-918",
                  "CWE-338", "CWE-601"]
MAX_BACKFILL = 1
_DECL = re.compile(r"\s*(import|from\s+\S+\s+import|#\s*include|package|using|require\s*\(|const\s+\w+\s*=\s*require)\b")
_NOARG = re.compile(r"\b(executeQuery|executeUpdate|execute|query)\s*\(\s*\)")   # runs an already-built statement
_CONST_ARG = re.compile(r"\(\s*([A-Z][A-Z0-9_]{2,}\b|[\"'`][^\"'`$]*[\"'`]\s*[,)])")


def backfill(cands: list[dict], signals: list[Signal]) -> list[dict]:
    """The small model sometimes spends its triage slots on safe code and skips a strong scanner sink
    (e.g. render_template_string on a string built from page data). Add the strongest uncovered one."""
    covered = {_int(c.get("line")) for c in cands}
    covered_cwes = {norm_cwe(c.get("cwe", "")) for c in cands}
    best = []
    for s in signals:
        if not s.is_sink or any(abs(s.line - ln) <= 2 for ln in covered):
            continue
        ranks = [BACKFILL_ORDER.index(c) for c in s.cwes if c in BACKFILL_ORDER]
        if not ranks or s.cwes[0] in covered_cwes or _DECL.match(s.text) or _NOARG.search(s.text):
            continue
        if _CONST_ARG.search(s.text):   # first argument is a constant (LAYOUT, "literal"): no input there
            continue
        best.append((min(ranks), s.line, s))
    out, used = [], set()
    for _, _, s in sorted(best, key=lambda x: (x[0], x[1])):
        if s.line in used:
            continue
        used.add(s.line)
        out.append({"line": s.line, "cwe": BACKFILL_ORDER[min(BACKFILL_ORDER.index(c) for c in s.cwes
                                                           if c in BACKFILL_ORDER)],
                    "sink": s.text, "source": "trace it in the code",
                    "reason": f"scanner flagged {s.label}; check whether attacker data reaches it"})
        if len(out) >= MAX_BACKFILL:
            break
    return out


_STEP: dict[int, str] = {}


def chat_json(client: Ollama, model: str, prompt: str, schema: dict, num_predict: int = 1024,
              stats: dict | None = None) -> dict:
    r = client.chat(model, [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}],
                    schema=schema, num_ctx=NUM_CTX, num_predict=num_predict)
    if stats is not None:
        st = stats.setdefault(_STEP.get(id(schema), "?"), {"calls": 0, "prompt_tok": 0, "prompt_s": 0.0,
                                                            "gen_tok": 0, "gen_s": 0.0})
        st["calls"] += 1
        st["prompt_tok"] += r.get("prompt_eval_count", 0)
        st["prompt_s"] = round(st["prompt_s"] + r.get("prompt_eval_duration", 0) / 1e9, 2)
        st["gen_tok"] += r.get("eval_count", 0)
        st["gen_s"] = round(st["gen_s"] + r.get("eval_duration", 0) / 1e9, 2)
    if os.environ.get("VH_PROFILE"):
        print(f"    [llm] {_STEP.get(id(schema), '?')}: prompt {r.get('prompt_eval_count', 0)} tok "
              f"{r.get('prompt_eval_duration', 0) / 1e9:.1f}s, gen {r.get('eval_count', 0)} tok "
              f"{r.get('eval_duration', 0) / 1e9:.1f}s", file=sys.stderr, flush=True)
    content = r["message"]["content"]
    try:
        return json.loads(content)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", content, re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except json.JSONDecodeError:
                pass
    return {}


def build_knowledge(index: Index, cand: dict, code_line: str, lang: str, budget: int = 5200) -> tuple[str, list[str]]:
    """Retrieve CWE card + related CWE/CVE/language chunks for one candidate."""
    cwe = norm_cwe(cand.get("cwe", ""))
    parts, used = [], []
    card = index.find_doc(cwe)
    if card:
        parts.append(index.doc_text(card, sections={"description", "example 1", "mitigations"}, max_chars=2000))
        used.append(card)
    query = f"{cwe} {cand.get('reason', '')} sink: {cand.get('sink', '')} {LANG_NAME.get(lang, lang)}"
    bm25_q = f"{code_line} {cand.get('sink', '')} {cwe} {lang}"
    for hit in index.search(query, k=6, bm25_query=bm25_q, per_doc=1):
        doc = hit.chunk["doc"]
        if doc in used:
            continue
        parts.append(hit.chunk["text"][:1400])
        used.append(doc)
        if sum(len(p) for p in parts) > budget:
            break
    cve_hits = [h for h in index.search(query, k=2, bm25_query=bm25_q, kinds={"cve"}, per_doc=1)
                if h.chunk["doc"] not in used]
    if cve_hits and sum(len(p) for p in parts) < budget + 1000:
        parts.append(cve_hits[0].chunk["text"][:1000])
        used.append(cve_hits[0].chunk["doc"])
    # Note: always appending the methodology's "incomplete defences" chunk here was tried (v9c) and cost 2-3
    # blind detections (the list of unrelated CWEs misled the CWE choice); it is only retrieved when relevant.
    return "\n\n---\n\n".join(parts)[: budget + 1200], used


_STEP.update({id(TRIAGE_SCHEMA): "triage", id(FINDING_SCHEMA): "analyze", id(VERIFY_SCHEMA): "verify"})


def log(msg: str, verbose: bool) -> None:
    if verbose:
        print(msg, file=sys.stderr, flush=True)


# ------------------------------------------------------------------ pipeline
def analyze_file(path: Path, client: Ollama, index: Index, model: str, verify: bool = True,
                 verbose: bool = False) -> FileReport:
    t0 = time.time()
    code = path.read_text(encoding="utf-8", errors="replace")
    lang = detect_language(path, code)
    code_lines = code.splitlines()
    signals = scan(code, lang)
    rep = FileReport(str(path), lang, len(code_lines), len(signals))
    log(f"[scan] {path.name}: {lang}, {len(code_lines)} lines, {len(signals)} signals", verbose)

    for a, b in windows(code_lines, signals):
        win_lines = code_lines[a - 1:b]
        win_code = numbered(win_lines, a)
        win_signals = [s for s in signals if a <= s.line <= b]

        # 2. triage
        tri = chat_json(client, model, TRIAGE_PROMPT.format(
            lang=LANG_NAME.get(lang, lang), name=path.name, signals=summarize(win_signals),
            code=win_code, max_c=MAX_CANDIDATES), TRIAGE_SCHEMA, num_predict=900, stats=rep.llm)
        cands = [c for c in tri.get("candidates", []) if isinstance(c, dict)][:MAX_CANDIDATES]
        if not cands:  # recall safety net: fall back to the strongest scanner sinks
            seen = set()
            for s in win_signals:
                if s.is_sink and s.line not in seen:
                    seen.add(s.line)
                    cands.append({"line": s.line, "cwe": s.cwes[0], "sink": s.text, "source": "unknown",
                                  "reason": f"scanner flagged {s.label}"})
                if len(cands) >= 2:
                    break
        cands = merge_candidates(cands)
        # vague candidates (e.g. CWE-20) are dropped from the report anyway when a specific finding exists,
        # so do not spend an analysis call on them unless the scanner names a specific CWE on that line
        specific = [c for c in cands if norm_cwe(c.get("cwe", "")) not in GENERIC_CWES]
        if specific:
            sink_lines = {s.line for s in win_signals if s.is_sink and any(x not in GENERIC_CWES for x in s.cwes)}
            cands = [c for c in cands if c in specific or _int(c.get("line")) in sink_lines]
        cands += backfill(cands, win_signals)
        log(f"[triage] lines {a}-{b}: " + "; ".join(f"{c.get('cwe')}@{c.get('line')}" for c in cands), verbose)

        for cand in cands:
            try:
                ln = int(cand.get("line") or 0)
            except (TypeError, ValueError):
                ln = 0
            code_line = code_lines[ln - 1].strip() if 1 <= ln <= len(code_lines) else cand.get("sink", "")
            # 3. retrieve
            knowledge, used = build_knowledge(index, cand, code_line, lang)
            log(f"[retrieve] {cand.get('cwe')}@{ln}: {', '.join(Path(u).stem for u in used)}", verbose)
            # 4. analyze
            f = chat_json(client, model, ANALYZE_PROMPT.format(
                knowledge=knowledge, lang=LANG_NAME.get(lang, lang), name=path.name, code=win_code, line=ln,
                cwe=cand.get("cwe", ""), reason=cand.get("reason", ""), sink=cand.get("sink", ""),
                source=cand.get("source", "")), FINDING_SCHEMA, num_predict=1200, stats=rep.llm)
            if not f or not f.get("vulnerable"):
                log(f"[analyze] {cand.get('cwe')}@{ln}: not vulnerable", verbose)
                rep.rejected.append({"candidate": cand, "stage": "analyze", "reason": f.get("root_cause", "")})
                continue
            f["cwe"] = PARENT_CWE.get(norm_cwe(f.get("cwe", "")), norm_cwe(f.get("cwe", "")))
            if f["cwe"] == "CWE-134" and literal_format(code_lines, _int(f.get("line")) or ln):
                log(f"[analyze] CWE-134@{ln}: format argument is a string literal", verbose)
                rep.rejected.append({"candidate": cand, "stage": "rule", "reason": "format argument is a literal"})
                continue
            f["knowledge_used"] = [Path(u).stem for u in used]
            log(f"[analyze] {f['cwe']}@{f.get('line')}: {f.get('severity')} {f.get('title')}", verbose)
            # 5. verify (skipped when the scanner independently sees a non-cryptographic RNG on the same line:
            # the LLM verifier judged these inconsistently from run to run)
            weak_rng = f["cwe"] in RANDOM_CWES and any(
                s.is_sink and abs(s.line - (_int(f.get("line")) or ln)) <= 1 and set(s.cwes) & RANDOM_CWES
                for s in signals)
            if weak_rng:
                f["verification"] = {"verdict": "confirmed", "reason": "scanner: non-cryptographic random generator"}
            if verify and not weak_rng:
                prompt = VERIFY_PROPERTY_PROMPT if f["cwe"] in PROPERTY_CWES else VERIFY_PROMPT
                v = chat_json(client, model, prompt.format(
                    lang=LANG_NAME.get(lang, lang), name=path.name, code=win_code, cwe=f["cwe"], cwe_name=f.get("cwe_name", ""),
                    line=f.get("line"), root_cause=f.get("root_cause", ""), source=f.get("source", ""),
                    sink=f.get("sink", "")), VERIFY_SCHEMA, num_predict=500, stats=rep.llm)
                f["verification"] = v
                if v.get("verdict") == "rejected":
                    log(f"[verify] rejected: {v.get('reason', '')[:120]}", verbose)
                    rep.rejected.append({"candidate": cand, "stage": "verify", "reason": v.get("reason", ""),
                                         "finding": {k: f.get(k) for k in ("cwe", "line", "source", "sink")},
                                         "verification": v})
                    continue
                log("[verify] confirmed", verbose)
            rep.findings.append(f)

    for f in rep.findings:
        refine_generic_cwe(f, signals)
        if not f.get("cwe_name"):
            card = index.find_doc(f["cwe"])
            if card:
                title = index.chunks[index.by_doc[card][0]]["title"]
                f["cwe_name"] = title.split(": ", 1)[-1]
    rep.findings = dedupe(rep.findings)
    rep.seconds = round(time.time() - t0, 1)
    return rep


# Pillar/class-level CWEs that say little on their own ("improper input validation").
GENERIC_CWES = {"CWE-20", "CWE-74", "CWE-707", "CWE-664", "CWE-693", "CWE-703", "CWE-710", "CWE-691",
                "CWE-284", "CWE-682", "CWE-435", "CWE-697", "CWE-1286"}


def refine_generic_cwe(f: dict, signals: list[Signal]) -> None:
    """Replace a vague CWE (e.g. CWE-20) with the scanner's specific hint for the same line."""
    if f["cwe"] not in GENERIC_CWES:
        return
    line = int(f.get("line") or 0)
    for s in signals:
        if abs(s.line - line) <= 1:
            specific = [c for c in s.cwes if c not in GENERIC_CWES]
            if specific:
                f.setdefault("related_cwes", []).append(f["cwe"])
                f["cwe"] = specific[0]
                f["cwe_name"] = ""  # filled from the KB card title by the caller
                f["refined_by"] = s.label
                return


CWE_FAMILIES = [
    {"CWE-78", "CWE-77", "CWE-88"},
    {"CWE-22", "CWE-23", "CWE-36", "CWE-73", "CWE-434", "CWE-98"},
    {"CWE-79", "CWE-80", "CWE-1336", "CWE-94", "CWE-95", "CWE-917"},
    {"CWE-89", "CWE-564", "CWE-943"},
    {"CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-125", "CWE-126", "CWE-129", "CWE-131", "CWE-190",
     "CWE-191", "CWE-680", "CWE-787", "CWE-805", "CWE-1284", "CWE-193"},
    {"CWE-330", "CWE-338", "CWE-331", "CWE-335", "CWE-337", "CWE-340", "CWE-640"},
    {"CWE-862", "CWE-863", "CWE-639", "CWE-284", "CWE-285", "CWE-287", "CWE-306"},
]


def same_family(a: str, b: str) -> bool:
    """Two different weaknesses in one function are kept apart unless they are steps of the same kind of bug
    (e.g. a path traversal and a shell injection two lines apart are two findings)."""
    if a == b or a in GENERIC_CWES or b in GENERIC_CWES:
        return True
    return any(a in f and b in f for f in CWE_FAMILIES)


def dedupe(findings: list[dict]) -> list[dict]:
    """Keep one finding per root cause and drop vague generic-CWE noise."""
    conf = {"High": 0, "Medium": 1, "Low": 2}
    findings = sorted(findings, key=lambda f: (f["cwe"] in GENERIC_CWES,
                                               SEVERITY_ORDER.get(f.get("severity"), 4),
                                               conf.get(f.get("confidence"), 3)))
    specific = [f for f in findings if f["cwe"] not in GENERIC_CWES]
    if specific:
        findings = specific
    else:  # a lone generic finding must be confident and not trivial
        findings = [f for f in findings if f.get("confidence") == "High" and f.get("severity") != "Low"]

    def same_root(a: dict, b: dict) -> bool:
        la, lb = int(a.get("line") or 0), int(b.get("line") or 0)
        if abs(la - lb) <= 1:             # one sink (line) = one root cause; other CWEs become "related"
            return True
        fa, fb = (a.get("function") or "").strip("`() "), (b.get("function") or "").strip("`() ")
        if fa and fa == fb and abs(la - lb) <= 5 and same_family(a["cwe"], b["cwe"]):
            return True   # steps of one flow in one function (build cmd, run cmd)
        if a["cwe"] != b["cwe"]:
            return False
        return abs(la - lb) <= 3 or bool(fa and fa == fb)

    kept: list[dict] = []
    for f in findings:
        owner = next((k for k in kept if same_root(k, f)), None)
        if owner is None:
            kept.append(f)
        elif f["cwe"] != owner["cwe"]:
            owner.setdefault("related_cwes", [])
            if f["cwe"] not in owner["related_cwes"]:
                owner["related_cwes"].append(f["cwe"])
    return kept


# ------------------------------------------------------------------ report
def to_markdown(reports: list[FileReport], model: str) -> str:
    total = sum(len(r.findings) for r in reports)
    out = ["# VulnHunter report", "",
           f"- Model: `{model}` (Ollama, local) — knowledge base: CWE/CVE RAG index",
           f"- Files analyzed: {len(reports)} — findings: {total}", ""]
    for r in reports:
        out += [f"## {r.path}", f"_Language: {LANG_NAME.get(r.language, r.language)}, {r.lines} lines, "
                f"{r.signals} scanner signals, {r.seconds}s_", ""]
        if r.error:
            out += [f"**Error:** {r.error}", ""]
            continue
        if not r.findings:
            out += ["No vulnerability found.", ""]
            continue
        for i, f in enumerate(r.findings, 1):
            out += [
                f"### Finding {i}: {f.get('title', '')}",
                f"- **CWE:** {f['cwe']} {f.get('cwe_name', '')}"
                + (f" (related: {', '.join(f['related_cwes'])})" if f.get("related_cwes") else ""),
                f"- **Severity:** {f.get('severity')}  —  **Confidence:** {f.get('confidence')}",
                f"- **Location:** `{f.get('function', '?')}`, line {f.get('line')}",
                f"- **Source → Sink:** {f.get('source', '')} → {f.get('sink', '')}",
                f"- **Root cause:** {f.get('root_cause', '')}",
                f"- **Attack scenario:** {f.get('attack_scenario', '')}",
                f"- **Similar known pattern:** {f.get('similar_cve', 'none')}",
                f"- **Fix:** {f.get('fix', '')}",
                f"- _Knowledge used: {', '.join(f.get('knowledge_used', []))}_",
                "",
            ]
    return "\n".join(out)


def collect(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    return sorted(p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in EXT_LANG
                  and not any(part in {".git", "node_modules", "venv", ".venv", "__pycache__"} for part in p.parts))


def scan_path(args, client: Ollama, index: Index) -> int:
    files = collect(args.target)
    if not files:
        print(f"no source files found in {args.target}", file=sys.stderr)
        return 2
    reports = []
    for i, p in enumerate(files):
        try:
            rep = analyze_file(p, client, index, args.model, verify=not args.no_verify, verbose=args.verbose)
        except OllamaError as e:
            rep = FileReport(str(p), "?", 0, 0, error=str(e))
        if i + 1 < len(files):
            client.unload(args.model)   # keeps Ollama's memory flat over many files
        reports.append(rep)
        print(f"{p}: {len(rep.findings)} finding(s) "
              + ", ".join(f"{f['cwe']}@{f.get('line')}" for f in rep.findings) + f"  [{rep.seconds}s]",
              file=sys.stderr, flush=True)
    md = to_markdown(reports, args.model)
    data = {"model": args.model, "files": [r.__dict__ for r in reports]}
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "report.md").write_text(md, encoding="utf-8")
        (args.out / "report.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"report written to {args.out / 'report.md'}", file=sys.stderr)
    print(md)
    return 0
