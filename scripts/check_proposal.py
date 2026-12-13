#!/usr/bin/env python3
"""Validate, report on, and assemble the research proposal.

Stdlib only.

  check_proposal.py check      word-count + checklist report (build/report.md); exit 1 on violation
  check_proposal.py assemble   write build/proposal-src.md (front-matter stripped, sections in order)
  check_proposal.py checklist  rewrite 00-checklist.md;  add --verify to only fail if out of date
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECTIONS_DIR = ROOT / "01-research-proposal"
LIMITS_FILE = ROOT / "06-application-requirements" / "word-limits.yaml"
BUILD = ROOT / "build"
CHECKLIST = ROOT / "00-checklist.md"
TOTAL_ITEMS = 11

CJK_RE = re.compile(r"[㐀-䶿一-鿿豈-﫿\U00020000-\U0002ffff]")
LATIN_TOKEN_RE = re.compile(r"[A-Za-z0-9]+(?:[-'.][A-Za-z0-9]+)*")


# ---------------------------------------------------------------- parsing
def parse_simple_yaml(text: str) -> dict:
    """Parse the indentation-based `key: value` subset used in this repo."""
    root: dict = {}
    stack: list[tuple[int, dict]] = [(-1, root)]
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].rstrip() if not raw.lstrip().startswith("#") else ""
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        key, _, value = line.strip().partition(":")
        value = value.strip()
        while stack[-1][0] >= indent:
            stack.pop()
        parent = stack[-1][1]
        if value == "":
            parent[key] = {}
            stack.append((indent, parent[key]))
        else:
            parent[key] = int(value) if value.isdigit() else value.strip("'\"")
    return root


def split_front_matter(text: str) -> tuple[dict, str]:
    if text.startswith("---\n"):
        end = text.find("\n---\n", 4)
        if end != -1:
            return parse_simple_yaml(text[4:end]), text[end + 5 :]
    return {}, text


def load_sections() -> list[dict]:
    sections = []
    for path in sorted(SECTIONS_DIR.glob("[0-9][0-9]-*.md")):
        meta, body = split_front_matter(path.read_text(encoding="utf-8"))
        for field in ("id", "title_zh", "limit_group", "status"):
            if field not in meta:
                sys.exit(f"{path.name}: front-matter missing '{field}'")
        sections.append({"path": path, "body": body, **meta})
    sections.sort(key=lambda s: int(s["id"]))
    ids = [int(s["id"]) for s in sections]
    if ids != list(range(1, TOTAL_ITEMS + 1)):
        sys.exit(f"expected section ids 1..{TOTAL_ITEMS}, found {ids}")
    return sections


# ---------------------------------------------------------------- counting
def plain_text(md: str) -> str:
    md = re.sub(r"\[(@[^\]]+)\]", " ", md)           # citations [@key; @key]
    md = re.sub(r"https?://\S+", " ", md)             # URLs
    md = re.sub(r"^:::.*$", " ", md, flags=re.M)      # fenced divs
    md = re.sub(r"^\s*\|?[-:| ]+\|?\s*$", " ", md, flags=re.M)  # table rules
    md = re.sub(r"[#*_`>|]", " ", md)                 # markup
    md = re.sub(r"^\s*(?:[-+]|\d+\.)\s+", " ", md, flags=re.M)  # list markers
    return md


def count_zh(md: str) -> int:
    text = plain_text(md)
    cjk = len(CJK_RE.findall(text))
    latin = len(LATIN_TOKEN_RE.findall(CJK_RE.sub(" ", text)))
    return cjk + latin


def count_en_words(md: str) -> int:
    return len(LATIN_TOKEN_RE.findall(plain_text(md)))


COUNTERS = {"zh": count_zh, "en_words": count_en_words}


# ---------------------------------------------------------------- commands
def cmd_check() -> int:
    sections = load_sections()
    groups = parse_simple_yaml(LIMITS_FILE.read_text(encoding="utf-8"))["groups"]
    totals = {g: 0 for g in groups}
    rows = []
    for s in sections:
        g = s["limit_group"]
        if g == "none":
            rows.append((s, "—", "不計"))
            continue
        if g not in groups:
            sys.exit(f"{s['path'].name}: unknown limit_group '{g}'")
        n = COUNTERS[groups[g]["unit"]](s["body"])
        totals[g] += n
        rows.append((s, str(n), g))

    failures = []
    lines = ["# Proposal Validation Report", "", "## Sections", "",
             "| # | 項目 | 狀態 | 字數 | 限制群組 |", "|---|------|------|-----:|----------|"]
    for s, n, g in rows:
        lines.append(f"| {s['id']} | {s['title_zh']} | {s['status']} | {n} | {g} |")
    lines += ["", "## Limits", "", "| 群組 | 字數 | 上限 | 結果 |", "|------|-----:|-----:|------|"]
    for g, spec in groups.items():
        ok = totals[g] <= int(spec["limit"])
        if not ok:
            failures.append(f"{spec['label']}: {totals[g]} > {spec['limit']}")
        unit = "words" if spec["unit"] == "en_words" else "字"
        lines.append(f"| {spec['label']} | {totals[g]} {unit} | {spec['limit']} | {'✅' if ok else '❌ 超過'} |")

    accepted = sum(1 for s in sections if s["status"] == "accepted")
    lines += ["", f"## Checklist progress: **{accepted}/{TOTAL_ITEMS}** accepted "
              f"({accepted * 100 // TOTAL_ITEMS}%)", ""]
    if failures:
        lines += ["## ❌ Failures", ""] + [f"- {f}" for f in failures]

    BUILD.mkdir(exist_ok=True)
    report = "\n".join(lines) + "\n"
    (BUILD / "report.md").write_text(report, encoding="utf-8")
    print(report)
    return 1 if failures else 0


def cmd_assemble() -> int:
    sections = load_sections()
    BUILD.mkdir(exist_ok=True)
    out = "\n\n".join(s["body"].strip() for s in sections) + "\n"
    (BUILD / "proposal-src.md").write_text(out, encoding="utf-8")
    print(f"wrote {BUILD / 'proposal-src.md'}")
    return 0


def render_checklist(sections: list[dict]) -> str:
    accepted = sum(1 for s in sections if s["status"] == "accepted")
    lines = ["# 研究計畫驗收 Checklist", "",
             "<!-- Generated by scripts/check_proposal.py checklist — edit `status:` in each "
             "section's front-matter, then run `make checklist`. -->", "",
             f"**正式驗收進度：{accepted}/{TOTAL_ITEMS}（{accepted * 100 // TOTAL_ITEMS}%）**", ""]
    for s in sections:
        box = "x" if s["status"] == "accepted" else " "
        lines.append(f"- [{box}] {s['title_zh']} — `{s['path'].relative_to(ROOT)}`")
    lines += ["", "勾選前確認：內容、文獻、字數（`make check`）及申請資格。", ""]
    return "\n".join(lines)


def cmd_checklist(verify: bool) -> int:
    content = render_checklist(load_sections())
    current = CHECKLIST.read_text(encoding="utf-8") if CHECKLIST.exists() else ""
    if verify:
        if current != content:
            print("00-checklist.md is out of date — run `make checklist`", file=sys.stderr)
            return 1
        print("00-checklist.md is up to date")
        return 0
    CHECKLIST.write_text(content, encoding="utf-8")
    print(f"wrote {CHECKLIST}")
    return 0


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in {"check", "assemble", "checklist"}:
        print(__doc__)
        return 2
    if argv[0] == "check":
        return cmd_check()
    if argv[0] == "assemble":
        return cmd_assemble()
    return cmd_checklist(verify="--verify" in argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
