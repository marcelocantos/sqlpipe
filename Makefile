# Owner gate (`make gate`) is the CI oracle. /release B.7 runs it.
# `gate-linux` is one of its stages and can be run alone; `gate-windows`
# is an optional extra OS check.
# `bullseye` is the standing-invariants hook for bullseye_convergence.

.PHONY: gate gate-full gate-linux gate-windows bullseye cv-test go-test check-dirty security publish-npm publish-npm-preflight tag-go-modules

gate:
	/bin/bash ./scripts/with-postgres.sh /bin/bash ./scripts/gate.sh

# A release gate: every TLC result is run again, none reused.
gate-full:
	SQLPIPE_GATE_FORCE=1 /bin/bash ./scripts/with-postgres.sh /bin/bash ./scripts/gate.sh

gate-linux:
	./scripts/gate-linux.sh

gate-windows:
	./scripts/gate-windows.sh

bullseye: gate check-dirty

cv-test:
	@cv test >/dev/null 2>&1 && echo "✓ cv test" || \
	  (echo "✗ cv test failed"; cv test; exit 1)

go-test:
	@for m in go/sqlpipe go/sqlpipe/transport/ws; do \
	  (cd $(CURDIR)/$$m && GOWORK=off go test ./... >/dev/null 2>&1) && echo "✓ go test $$m" || \
	  { echo "✗ go test $$m failed"; cd $(CURDIR)/$$m && GOWORK=off go test ./...; exit 1; }; \
	done

check-dirty:
	@dirty=$$(git status --porcelain | grep -vE 'bullseye\.yaml$$' || true); \
	if [ -z "$$dirty" ]; then echo "✓ working tree clean"; \
	else \
	  echo ""; \
	  echo "================================================================"; \
	  echo "⚠  DIRTY WORKING TREE"; \
	  echo ""; \
	  echo "Warning only — invariants still pass (exit 0)."; \
	  echo "Look at the files below before starting a new target."; \
	  echo "Leftover work from a different objective → park it in a commit first."; \
	  echo "This session's WIP on the recommended target → continue."; \
	  echo "================================================================"; \
	  echo "$$dirty"; \
	  echo "================================================================"; \
	  echo ""; \
	fi


security:
	cd go/sqlpipe && GOWORK=off govulncheck ./...
	cd go/sqlpipe/transport/ws && GOWORK=off govulncheck ./...
	cd web && npm audit --audit-level=high

# A release runs publish-npm-preflight before the GitHub release is
# created and publish-npm after. Neither reads this working tree: see
# scripts/publish-npm.py. A non-zero status fails the release.
#
# VERSION is the release version without the leading v. It must be given
# on the command line, so a VERSION left in the environment cannot pick
# the release. The recipe hands it over as the shell's $VERSION, not as
# make text, so nothing in it is run by the shell.
npm_usage = @echo "usage: make $@ VERSION=<x.y.z>  (on the command line, no leading v)" >&2; exit 2

publish-npm:
ifeq ($(origin VERSION),command line)
	python3 -I scripts/publish-npm.py "$$VERSION"
else
	$(npm_usage)
endif

publish-npm-preflight:
ifeq ($(origin VERSION),command line)
	python3 -I scripts/publish-npm.py --preflight "$$VERSION"
else
	$(npm_usage)
endif

# Run after the release tag exists: tags the Go modules on its commit.
tag-go-modules:
ifeq ($(origin VERSION),command line)
	python3 -I scripts/tag-go-modules.py "$$VERSION"
else
	$(npm_usage)
endif
