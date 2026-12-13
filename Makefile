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

# ---------------------------------------------------------------- SCIRF code
UV      ?= uv
C1_COMMIT = $(shell $(UV) run python -c 'from scirf import lock; print(lock.load()["modules"]["C1"]["commit"])')
SEEDS   ?= 0..9

.PHONY: test go-test py-test lint lock lock-verify pqc-bench geoai-ladder ablate report agent-eval \
        live-up live-down live-run mcp-validate appendix

test: go-test py-test

go-test:
	cd crypto && go vet ./... && go test ./...

py-test:
	$(UV) run pytest

lint:
	cd crypto && test -z "$$(gofmt -l .)"
	$(UV) run ruff check src tests

lock:
	$(UV) run scirf lock

lock-verify:
	$(UV) run scirf lock --verify --remote

pqc-bench:
	$(UV) run scirf pqc-bench

geoai-ladder:
	$(UV) run scirf geoai ladder --seeds $(SEEDS)

ablate:
	$(UV) run scirf ablate --seeds $(SEEDS)

report:
	$(UV) run scirf report

agent-eval:
	$(UV) run scirf adapter agent-eval

M3_COMMIT = $(shell $(UV) run python -c 'from scirf import lock; print(lock.load()["modules"]["M3"]["commit"])')

# A fresh random DB password per run; never written to disk.
mcp-validate:
	export M3_COMMIT=$(M3_COMMIT) MCP_DB_PASSWORD=$$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))'); \
	docker compose -f deploy/mutual-mcp.compose.yaml up --build --abort-on-container-exit --exit-code-from harness; \
	rc=$$?; docker compose -f deploy/mutual-mcp.compose.yaml down -v; exit $$rc

live-up:
	C1_COMMIT=$(C1_COMMIT) docker compose -f deploy/compose.yaml up -d --build --wait

live-down:
	C1_COMMIT=$(C1_COMMIT) docker compose -f deploy/compose.yaml down -v

live-run:
	SCIRF_CRYPTO_URL=http://127.0.0.1:18090 $(UV) run scirf run $${SCIRF_EXPERIMENT:-E5} --live --seeds 0 --gateway http://127.0.0.1:18085 --soc http://127.0.0.1:18083 --limit $${LIMIT:-300}

# Supporting-evidence PDF: research report, kept separate from the proposal.
appendix: $(BUILD)/supporting-evidence.pdf
$(BUILD)/supporting-evidence.pdf: research/results/report.md docs/methodology.md docs/research-limitations.md
	mkdir -p $(BUILD)
	$(PANDOC) docs/methodology.md research/results/report.md docs/research-limitations.md \
	  --metadata-file=$(META) --metadata title="SCIRF — Supporting Evidence" --pdf-engine=xelatex \
	  -V mainfont="DejaVu Sans" -V sansfont="DejaVu Sans" -V monofont="DejaVu Sans Mono" \
	  -V fontsize=9pt -V geometry:landscape,margin=1.5cm -o $@
