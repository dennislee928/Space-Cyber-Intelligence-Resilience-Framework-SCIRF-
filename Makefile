# Research proposal build. Requires: python3, pandoc (>= 3), xelatex + xeCJK, Noto CJK fonts.
PYTHON  ?= python3
PANDOC  ?= pandoc
BUILD   := build
SRC     := $(BUILD)/proposal-src.md
META    := 01-research-proposal/metadata.yaml
CSL     := csl/ieee.csl
SOURCES := $(wildcard 01-research-proposal/*.md) 01-research-proposal/11-references.bib $(META)

PANDOC_COMMON := --metadata-file=$(META) --citeproc --csl=$(CSL) --resource-path=.

.PHONY: all check checklist checklist-verify md pdf docx clean

all: check checklist-verify md pdf

check:
	$(PYTHON) scripts/check_proposal.py check

checklist:
	$(PYTHON) scripts/check_proposal.py checklist

checklist-verify:
	$(PYTHON) scripts/check_proposal.py checklist --verify

$(SRC): $(SOURCES) scripts/check_proposal.py
	$(PYTHON) scripts/check_proposal.py assemble

md: $(BUILD)/research-proposal-zh.md
$(BUILD)/research-proposal-zh.md: $(SRC) $(CSL)
	$(PANDOC) $(SRC) $(PANDOC_COMMON) -t gfm-raw_html --wrap=none -s -o $@

pdf: $(BUILD)/research-proposal.pdf
$(BUILD)/research-proposal.pdf: $(SRC) $(CSL)
	$(PANDOC) $(SRC) $(PANDOC_COMMON) --pdf-engine=xelatex -o $@

docx: $(BUILD)/research-proposal.docx
$(BUILD)/research-proposal.docx: $(SRC) $(CSL)
	$(PANDOC) $(SRC) $(PANDOC_COMMON) -o $@

clean:
	rm -rf $(BUILD)
