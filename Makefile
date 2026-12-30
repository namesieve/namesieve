# All tools run in containers. Only this worktree is mounted.
RUST_IMAGE  := rust:1.100.1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f
UV_IMAGE    := ghcr.io/astral-sh/uv:python3.14-trixie-slim@sha256:e77ac878fd4efce2e1def4c187ce5c96b81ad57ef7a744adb29e668650479e02
TRIVY_IMAGE := aquasec/trivy:0.75.0@sha256:af6acf9a6b85dfe389a1941505c0ce9efef52a4719635e1a962f022a3d855daa
# A git worktree keeps its data outside the mount, so the host reads the commit.
COMMIT := $(shell git describe --always --dirty --abbrev=40 --match=-none 2>/dev/null)
RUN = mkdir -p .cache/home && docker run --rm -e BUILD_COMMIT=$(COMMIT) -u $(shell id -u):$(shell id -g) -v $(CURDIR):/work -w /work -e HOME=/work/.cache/home

.PHONY: ci release lint test fmt bench build lock audit e2e e2e-docs

ci: ## All CI checks
	$(RUN) $(RUST_IMAGE) scripts/ci/rust-checks.sh
	$(MAKE) e2e
	$(MAKE) audit

lint:
	$(RUN) $(RUST_IMAGE) scripts/ci/rust-checks.sh fmt lint

test bench build lock:
	$(RUN) $(RUST_IMAGE) scripts/ci/rust-checks.sh $@

fmt:
	$(RUN) $(RUST_IMAGE) scripts/ci/rust-checks.sh fix

e2e: ## End-to-end tests
	$(RUN) $(RUST_IMAGE) scripts/ci/rust-checks.sh bin
	$(RUN) $(UV_IMAGE) scripts/ci/e2e.sh

e2e-docs: ## Format the tests and write test_scenarios.md
	$(RUN) $(UV_IMAGE) scripts/ci/e2e.sh docs

release: ## The program of a release for this computer in dist/, without a signature
	$(subst docker run,docker run -e BUILD_VERSION=$(shell sh scripts/ci/version.sh),$(RUN)) $(RUST_IMAGE) scripts/ci/release.sh build

audit:
	$(RUN) --entrypoint sh $(TRIVY_IMAGE) scripts/ci/trivy.sh
