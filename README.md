# Space-Cyber-Intelligence-Resilience-Framework (SCIRF)

Source for the 116 年度教育部留學獎學金研究計畫 proposal:

> **Enhancing Satellite Ground Segment Cyber Resilience through Geospatial Artificial Intelligence and Post-Quantum Cryptography: A Modular Framework and Controlled Security Evaluation**

The proposal is the main deliverable; the other repositories serve as supporting evidence.

## Layout

| Path | Purpose |
|------|---------|
| `00-checklist.md` | 11-item acceptance checklist (generated, do not edit by hand) |
| `01-research-proposal/` | One Markdown file per required section, `11-references.bib`, pandoc `metadata.yaml` |
| `06-application-requirements/word-limits.yaml` | Word limits enforced by CI |
| `scripts/check_proposal.py` | Word-count validator, checklist generator, section assembler (stdlib only) |
| `csl/ieee.csl` | Numeric citation style |
| `.github/workflows/build-proposal.yml` | CI: validate → build `.md` / `.pdf` / `.docx` → artifacts (Release on `v*` tags) |

## Workflow

1. Edit the section files and cite with `[@key]` (keys are in `11-references.bib`).
2. When a section is final, set `status: accepted` in its front-matter and run `make checklist`.
3. `make check` validates the word limits: 中文摘要 ≤ 1,000 字, English abstract ≤ 1,000 words, the six body sections ≤ 5,000 字 combined, and expected outcomes ≤ 1,000 字.
4. Push. CI builds `research-proposal-zh.md`, `research-proposal.pdf` and `research-proposal.docx`. Tag `vX.Y.Z` (or `vX.Y.Z-draft` for a prerelease) to publish a Release.

## Local build

```sh
make check            # needs only python3
make md pdf docx      # needs pandoc ≥ 3, XeLaTeX (xeCJK) and Noto CJK fonts
```
