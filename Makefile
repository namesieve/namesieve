# All tools run in containers. Only this worktree is mounted.
RUST_IMAGE  := rust:1.101.0-trixie@sha256:5acc77a1b13f4770295cabb9bec92ad15fea1f773af2e468a26af954b2fb31be
UV_IMAGE    := ghcr.io/astral-sh/uv:python3.14-trixie-slim@sha256:e77ac878fd4efce2e1def4c187ce5c96b81ad57ef7a744adb29e668650479e02
TRIVY_IMAGE := aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
# A git worktree keeps its data outside the mount, so the host reads the commit.
COMMIT := $(shell git describe --always --dirty --abbrev=40 --match=-none 2>/dev/null)
RUN = mkdir -p .cache/home && docker run --rm -e BUILD_COMMIT=$(COMMIT) -u $(shell id -u):$(shell id -g) -v $(CURDIR):/work -w /work -e HOME=/work/.cache/home

# The tests of the neighbor table change the network of their container. Only root can do this.
NETWORK = --cap-add NET_ADMIN --sysctl net.ipv6.conf.all.disable_ipv6=0 -e E2E_NETWORK=1

.PHONY: ci release lint test fmt bench build lock audit cargo-audit e2e e2e-docs e2e-release release-sign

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
	$(subst -u $(shell id -u):$(shell id -g),-u 0 $(NETWORK),$(RUN)) $(UV_IMAGE) scripts/ci/e2e.sh network

e2e-docs: ## Format the tests and write test_scenarios.md
	$(RUN) $(UV_IMAGE) scripts/ci/e2e.sh docs

release: ## The files of a release for this computer in dist/, without a signature
	$(subst docker run,docker run -e BUILD_VERSION=$(shell sh scripts/ci/version.sh),$(RUN)) $(RUST_IMAGE) scripts/ci/release.sh build

e2e-release: ## End-to-end tests of the program in dist/
	$(RUN) $(UV_IMAGE) scripts/ci/e2e.sh release

release-sign: ## Sign the files in builds/ with RELEASE_SIGNING_KEY
	$(subst docker run,docker run -e RELEASE_SIGNING_KEY -e BUILD_VERSION=$(shell sh scripts/ci/version.sh),$(RUN)) $(RUST_IMAGE) scripts/ci/release.sh sign

audit: cargo-audit
	$(RUN) --entrypoint sh $(TRIVY_IMAGE) scripts/ci/trivy.sh

cargo-audit: ## Known advisories for the crates in Cargo.lock
	$(RUN) $(RUST_IMAGE) scripts/ci/rust-checks.sh audit
