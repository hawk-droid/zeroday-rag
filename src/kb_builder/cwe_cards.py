"""Generate retrieval-oriented CWE cards (Markdown) from the MITRE CWE XML.

Usage:
    uv run python src/kb_builder/cwe_cards.py [--xml data/raw/cwec_v5.0.xml] [--out kb/cwe]

Build-time only (the XML is downloaded once from cwe.mitre.org). Each card is a
single Markdown file with a short header block (ID, name, languages, code
indicators) followed by short self-contained sections, so that each section
remains meaningful when chunked.
"""

from __future__ import annotations

import argparse
import re
import sys
import textwrap
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from sinks import SINKS, indicators, languages  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
NS = "{http://cwe.mitre.org/cwe-8}"
XHTML = "{http://www.w3.org/1999/xhtml}"
TOP25_VIEWS = {"1425": 2023, "1430": 2024, "1435": 2025}

MAX_EXAMPLES = 2
MAX_CODE_LINES = 22
MAX_MITIGATIONS = 4
MAX_OBSERVED = 5
MAX_PARA = 600  # characters per prose paragraph


# ---------------------------------------------------------------- text utils
def clean(s: str) -> str:
    return re.sub(r"[ \t]+", " ", re.sub(r"\s*\n\s*", " ", s)).strip()


def prose(elem: ET.Element | None, limit: int = MAX_PARA) -> str:
    """Flatten an element with optional XHTML children into plain prose."""
    if elem is None:
        return ""
    parts: list[str] = []

    def walk(e: ET.Element) -> None:
        tag = e.tag.replace(XHTML, "").replace(NS, "")
        if tag == "li":
            parts.append("\n- ")
        elif tag in ("p", "div", "br"):
            parts.append("\n")
        if e.text:
            parts.append(e.text)
        for c in e:
            walk(c)
            if c.tail:
                parts.append(c.tail)

    walk(elem)
    lines = [clean(x) for x in "".join(parts).split("\n")]
    text = "\n".join(x for x in lines if x)
    text = re.sub(r"\n(?!- )", " ", text)  # keep list items on their own lines
    if len(text) > limit:
        cut = text[:limit]
        text = cut[: cut.rfind(" ")] + " …"
    return text


def code(elem: ET.Element) -> str:
    """Render an Example_Code element as plain source text."""
    out: list[str] = []

    def walk(e: ET.Element, depth: int) -> None:
        tag = e.tag.replace(XHTML, "")
        # Lines after a <br> keep the indentation of the enclosing margin-left div.
        if tag == "br":
            out.append("\n" + "    " * depth)
        elif tag == "div" and "margin-left" in e.get("style", ""):
            out.append("\n" + "    " * depth)
        if e.text and e.text.strip():
            out.append(e.text.strip("\n\t"))
        for c in e:
            walk(c, depth + (1 if c.tag.endswith("div") and "margin-left" in c.get("style", "") else 0))
            if c.tail and c.tail.strip():
                out.append(c.tail.strip("\n\t"))
        if tag == "div":
            out.append("\n")

    walk(elem, 0)
    lines = [ln.rstrip() for ln in "".join(out).split("\n")]
    lines = [ln for ln in lines if ln.strip()]
    if len(lines) > MAX_CODE_LINES:
        lines = lines[:MAX_CODE_LINES] + ["... (truncated)"]
    return "\n".join(lines)


LANG_FENCE = {"C": "c", "C++": "cpp", "Java": "java", "PHP": "php", "Python": "python", "JavaScript": "javascript",
              "Perl": "perl", "C#": "csharp", "Go": "go", "Rust": "rust", "Ruby": "ruby", "SQL": "sql",
              "Shell": "sh", "HTML": "html", "XML": "xml", "JSP": "jsp", "ASP.NET": "aspx"}
LANG_DISPLAY = {"c": "C", "cpp": "C++", "java": "Java", "php": "PHP", "python": "Python",
                "javascript": "JavaScript", "go": "Go", "csharp": "C#"}


# ---------------------------------------------------------------- selection
def select_ids(root: ET.Element) -> tuple[list[str], dict[str, list[int]]]:
    top25: dict[str, list[int]] = {}
    for view in root.find(f"{NS}Views"):
        year = TOP25_VIEWS.get(view.get("ID"))
        if not year:
            continue
        for m in view.find(f"{NS}Members"):
            top25.setdefault(m.get("CWE_ID"), []).append(year)
    ids = set(top25) | {str(k) for k in SINKS}
    return sorted(ids, key=int), top25


# ---------------------------------------------------------------- rendering
def short_name(w: ET.Element) -> str:
    for d in w.findall(f"{NS}Dimensions/{NS}Dimension"):
        if d.get("Type") == "Common-Name":
            return clean(d.text or "")
    for t in w.findall(f"{NS}Alternate_Terms/{NS}Alternate_Term"):
        if "Common-Name" in [r.text for r in t.findall(f"{NS}Role")]:
            return clean(t.findtext(f"{NS}Term") or "")
    return ""


def render(w: ET.Element, names: dict[str, str], top25: dict[str, list[int]]) -> str:
    cid = w.get("ID")
    name = clean(w.get("Name", ""))
    common = short_name(w)
    title = f"CWE-{cid}: {name}" + (f" ({common})" if common and common.lower() not in name.lower() else "")

    xml_langs = {l.get("Name") or l.get("Class") for l in w.findall(f"{NS}Applicable_Platforms/{NS}Language")}
    xml_langs = {x for x in xml_langs if x and "Language-" not in x}
    langs = sorted(xml_langs | {LANG_DISPLAY.get(x, x) for x in languages(int(cid))})
    alt = [clean(t.findtext(f"{NS}Term") or "") for t in w.findall(f"{NS}Alternate_Terms/{NS}Alternate_Term")]
    related = []
    for r in w.findall(f"{NS}Related_Weaknesses/{NS}Related_Weakness"):
        if r.get("View_ID") == "1000" and r.get("Nature") in ("ChildOf", "CanPrecede", "PeerOf", "CanFollow"):
            rid = r.get("CWE_ID")
            related.append(f"{r.get('Nature')} CWE-{rid}" + (f" ({names[rid]})" if rid in names else ""))
    ind = indicators(int(cid))

    out = [f"# {title}", ""]
    out.append(f"- **ID:** CWE-{cid}")
    out.append(f"- **Abstraction:** {w.get('Abstraction')}")
    if top25.get(cid):
        out.append(f"- **CWE Top 25:** {', '.join(map(str, sorted(top25[cid])))}")
    if langs:
        out.append(f"- **Languages:** {', '.join(langs)}")
    if alt:
        out.append(f"- **Also known as:** {', '.join(dict.fromkeys(alt))}")
    if ind:
        out.append(f"- **Look for in code:** {', '.join(f'`{x}`' for x in ind)}")
    if related:
        out.append(f"- **Related:** {'; '.join(related[:6])}")
    out.append("")

    out += [f"## CWE-{cid} description", prose(w.find(f"{NS}Description"), 800)]
    ext = prose(w.find(f"{NS}Extended_Description"), 700)
    if ext:
        out += ["", ext]
    out.append("")

    cons = []
    for c in w.findall(f"{NS}Common_Consequences/{NS}Consequence"):
        scope = "/".join(s.text for s in c.findall(f"{NS}Scope"))
        impact = "; ".join(i.text for i in c.findall(f"{NS}Impact"))
        note = prose(c.find(f"{NS}Note"), 200)
        cons.append(f"- **{scope}:** {impact}" + (f". {note}" if note else ""))
    if cons:
        out += [f"## CWE-{cid} consequences", *cons[:4], ""]

    exs = w.findall(f"{NS}Demonstrative_Examples/{NS}Demonstrative_Example")
    shown = 0
    for ex in exs:
        blocks = [c for c in ex.findall(f"{NS}Example_Code") if c.get("Nature") in ("Bad", "Good")]
        if not blocks:
            continue
        shown += 1
        lang_set = {c.get("Language") for c in blocks if c.get("Language")}
        hdr = f"## CWE-{cid} example {shown}" + (f" ({', '.join(sorted(lang_set))})" if lang_set else "")
        out += [hdr, prose(ex.find(f"{NS}Intro_Text"), 400), ""]
        for c in blocks[:3]:
            body = code(c)
            if not body:
                continue
            fence = LANG_FENCE.get(c.get("Language") or "", "")
            label = "Vulnerable" if c.get("Nature") == "Bad" else "Fixed"
            out += [f"{label}:", f"```{fence}", body, "```"]
        # Attack payload blocks are omitted, so drop sentences that introduce them ("...such as:").
        expl = [prose(b, 350) for b in ex.findall(f"{NS}Body_Text")][:3]
        expl = [e for e in expl if e and not e.endswith(":")]
        if expl:
            out += ["", " ".join(expl)]
        out.append("")
        if shown >= MAX_EXAMPLES:
            break

    mits = []
    for m in w.findall(f"{NS}Potential_Mitigations/{NS}Mitigation"):
        phase = "/".join(p.text for p in m.findall(f"{NS}Phase"))
        if not any(p in phase for p in ("Implementation", "Architecture", "Build")):
            continue
        txt = prose(m.find(f"{NS}Description"), 350)
        if txt:
            mits.append(f"- *{phase}:* {txt}")
    mits.sort(key=lambda m: 0 if m.startswith("- *Implementation") else 1)  # code-level fixes first
    if mits:
        out += [f"## CWE-{cid} mitigations", *mits[:MAX_MITIGATIONS], ""]

    dets = []
    for d in w.findall(f"{NS}Detection_Methods/{NS}Detection_Method"):
        method = d.findtext(f"{NS}Method")
        if method and ("Static" in method or "Manual" in method or "Automated" in method):
            dets.append(f"- *{method}:* {prose(d.find(f'{NS}Description'), 250)}")
    if dets:
        out += [f"## CWE-{cid} detection", *dets[:2], ""]

    obs = []
    for o in w.findall(f"{NS}Observed_Examples/{NS}Observed_Example")[:MAX_OBSERVED]:
        obs.append(f"- {o.findtext(f'{NS}Reference')}: {prose(o.find(f'{NS}Description'), 200)}")
    if obs:
        out += [f"## CWE-{cid} observed examples (real CVEs)", *obs, ""]

    out.append("_Source: MITRE CWE (cwe.mitre.org), used under the CWE Terms of Use._")
    return "\n".join(out).rstrip() + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--xml", type=Path, default=ROOT / "data/raw/cwec_v5.0.xml")
    ap.add_argument("--out", type=Path, default=ROOT / "kb/cwe")
    args = ap.parse_args()

    root = ET.parse(args.xml).getroot()
    weaknesses = {w.get("ID"): w for w in root.find(f"{NS}Weaknesses")}
    names = {i: clean(w.get("Name", "")) for i, w in weaknesses.items()}
    ids, top25 = select_ids(root)

    args.out.mkdir(parents=True, exist_ok=True)
    for old in args.out.glob("CWE-*.md"):
        old.unlink()
    written, missing, deprecated = 0, [], []
    for cid in ids:
        w = weaknesses.get(cid)
        if w is None:
            missing.append(cid)
            continue
        if w.get("Status") == "Deprecated":
            deprecated.append(cid)
            continue
        (args.out / f"CWE-{cid}.md").write_text(render(w, names, top25), encoding="utf-8")
        written += 1
    print(f"wrote {written} cards to {args.out}")
    if missing:
        print("not a Weakness (category/view) or absent:", ", ".join(missing))
    if deprecated:
        print("deprecated, skipped:", ", ".join(deprecated))


if __name__ == "__main__":
    main()
