export PYTHONDONTWRITEBYTECODE := 1
VERSION := $(shell cat VERSION)
NAME    := nirikshak
PY      := $(shell git ls-files "*.py" 2>/dev/null || find . -name "*.py" -not -path "./dist/*")
SH      := install.sh tools/move-to-nas.sh clients/linux/setup-linux-client.sh scripts/build-release.sh tests/run-tests.sh cron/nirikshak-compress-archive cron/nirikshak-check-archive-mount cron/nirikshak-disk-check

.PHONY: all lint test dist clean

all: lint test

lint:
	@python3 -c 'import sys; [compile(open(f).read(), f, "exec") for f in sys.argv[1:]]' $(PY) && echo "python: ok"
	@for f in $(SH); do bash -n "$$f" || exit 1; done; echo "bash -n: ok"
	@if command -v shellcheck >/dev/null; then shellcheck -S warning $(SH) && echo "shellcheck: ok"; else echo "shellcheck: not installed, skipped"; fi

test:
	@bash tests/run-tests.sh

dist:
	@bash scripts/build-release.sh

clean:
	rm -rf dist
