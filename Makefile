export BLOOD_TOOLCHAIN_AUTO := 0
export BLOOD_OFFLINE := 1
export PYTHONDONTWRITEBYTECODE := 1

BLOOD ?= /Users/lestercrafton/.blood/bin/blood
PYTHON ?= python3

.PHONY: all check lint test test-prop build negative test-mcp agensi-check bench recount bench-accepted recount-accepted clean

all: check lint test test-prop build negative test-mcp agensi-check recount

check:
	$(BLOOD) --json check

lint:
	$(BLOOD) lint

test:
	$(BLOOD) test

test-prop:
	$(BLOOD) test --seeds 256 --engine vm
	$(BLOOD) test --seeds 256 --release

build:
	$(BLOOD) build cli.main --release --opt 3 -o cli/blood-scrub

negative:
	$(PYTHON) -B -I bench/verify_negative.py

test-mcp: build
	$(PYTHON) -B -I bench/test_mcp.py

agensi-check:
	$(PYTHON) -B -I agensi/blood-scrub-skill/scripts/scrub_verify.py demo
	$(PYTHON) -B -I agensi/blood-scrub-skill/scripts/scrub_verify.py example | $(PYTHON) -B -I agensi/blood-scrub-skill/scripts/scrub_verify.py verify

bench: build
	$(PYTHON) -B -I bench/run_bench.py

recount:
	$(PYTHON) -B -I bench/recount.py

bench-accepted: build
	$(PYTHON) -B -I bench/run_accepted_benchmarks.py --cache-dir /tmp/blood_scrub_bench_cache --tag v0.2.0

recount-accepted:
	$(PYTHON) -B -I bench/recount_accepted.py --tag v0.2.0

clean:
	rm -f cli/blood-scrub core/blood-scrub *.wasm *.profdata
	find . -name '__pycache__' -type d -exec rm -rf {} +
	find . -name '*.pyc' -delete
