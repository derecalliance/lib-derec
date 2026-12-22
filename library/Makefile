.DEFAULT_GOAL := all

# `all` is the only public target, and it is all-or-nothing.
#
# Per-package targets used to exist (`make nodejs`, `make go`, ...). They are
# gone deliberately: every release problem this repository has hit came from a
# step that was available to skip — a package built without its tests, a
# manifest staged but not published, a version bumped in one place. A build
# that can be run partially will eventually be run partially.
#
# So this runs everything, in order, and stops at the first failure. If it
# exits zero, every package is built, every test has passed, and every staged
# artifact reports the same version. That is the only signal needed before
# publishing.
#
# Internal targets are prefixed `_` to keep them out of the tab-completion a
# developer sees; nothing outside this file should depend on them.

.PHONY: all check-descriptor _preflight _audit _lint _docs _test-rust _test-plugins _build _packages \
        _test-packaging _test-native _test-js _e2e _e2e-rust _verify-versions

ROOT := ..
VERSION := $(shell $(ROOT)/scripts/get-version.sh)

# Postgres for the sqlx plugin's tests and e2e suite, started from
# e2e-tests/postgres-sqlx/docker-compose.yml. Override either on the command
# line to point the runs at another server.
PG_SQLX_PORT ?= 15433
PG_SQLX_URL ?= postgres://postgres:postgres@localhost:$(PG_SQLX_PORT)/derec_test

define section
	@printf '\n\033[1m── %s\033[0m\n' $(1)
endef

all: _preflight _audit _lint _docs _test-rust _test-plugins _e2e-rust _build _packages _test-packaging _test-native _test-js _e2e check-descriptor _verify-versions
	$(call section,"Release build complete")
	@printf 'Every package built and verified at version %s.\n' '$(VERSION)'
	@printf 'Staged for publication:\n'
	@printf '  crates      protobufs, cryptography, types, primitives, library (publish from source)\n'
	@printf '  npm         library/target/pkg-{nodejs,web,react-native}\n'
	@printf '  nuget       packages/dotnet/DeRec.Library/bin/Release/DeRec.Library.%s.nupkg\n' '$(VERSION)'
	@printf '  go          tag packages/go/v%s\n' '$(VERSION)'

check-descriptor:
	../scripts/check-descriptor-optional.sh

# Fail early and by name rather than partway through with a cryptic error from
# whichever tool happens to be missing.
_preflight:
	$(call section,"Preflight")
	@for tool in cargo rustup cargo-deny cargo-shear wasm-pack cbindgen cargo-ndk dotnet go node npx rsync lipo xcodebuild docker; do \
	  command -v $$tool >/dev/null 2>&1 || { echo "missing required tool: $$tool" >&2; exit 1; }; \
	done
	@test -n "$$ANDROID_NDK_HOME" || { echo "ANDROID_NDK_HOME is not set" >&2; exit 1; }
	@test -d "$$ANDROID_NDK_HOME" || { echo "ANDROID_NDK_HOME does not exist: $$ANDROID_NDK_HOME" >&2; exit 1; }
	@docker info >/dev/null 2>&1 || { echo "docker daemon is not running (needed by the Postgres e2e suite)" >&2; exit 1; }
	@test -n '$(VERSION)' || { echo "scripts/get-version.sh produced no version" >&2; exit 1; }
	@echo "tools present; building version $(VERSION)"

# Known vulnerabilities and yanked versions among the workspace's
# dependencies, from the RustSec advisory database (fetched, so this needs
# the network). Policy and justified exceptions are in deny.toml. A fix
# shipped without an advisory is not caught here: read the security notes of
# the cryptographic dependencies' changelogs before a release.
_audit:
	$(call section,"Dependency advisories")
	cd $(ROOT) && cargo deny check advisories

_lint:
	$(call section,"Lint")
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings
	# `ffi` and `logging` are not default features: without this run the C
	# ABI layer and every logging call site would never be linted.
	cargo clippy --workspace --all-targets --all-features -- -D warnings
	cargo clippy -p derec-library --target wasm32-unknown-unknown -- -D warnings
	cargo clippy -p derec-interop --target wasm32-unknown-unknown -- -D warnings
	cargo shear
	# The SQL e2e crates and the compatibility tests are their own Cargo
	# projects, outside the workspace, so the runs above do not reach them.
	cd $(ROOT)/e2e-tests/sqlite && cargo fmt -- --check && cargo clippy --all-targets -- -D warnings && cargo shear
	cd $(ROOT)/e2e-tests/postgres && cargo fmt -- --check && cargo clippy --all-targets -- -D warnings && cargo shear
	cd $(ROOT)/e2e-tests/postgres-sqlx && cargo fmt -- --check && cargo clippy --all-targets -- -D warnings && cargo shear
	cd $(ROOT)/compat-tests && cargo fmt -- --check && cargo clippy --all-targets -- -D warnings

# Six crates publish to docs.rs, so a broken intra-doc link is as public as
# a broken API. `-D warnings` makes rustdoc's lints fail the build the way
# clippy's already do.
#
# Three configurations, because a link can resolve under one and not another
# and each of these has caught something the others did not:
#
#   default          what `cargo doc` gives someone with this crate as a
#                    dependency. Strictest for links *into* gated items,
#                    since those items are absent here.
#   --features serde what docs.rs publishes, per `package.metadata.docs.rs`.
#                    The state records exist only with this feature, so
#                    their docs are unchecked without it.
#   wasm32           the crates as the WASM bindings compile them. Nothing
#                    else in this file reads those docs, and `cargo doc`
#                    never runs for that target incidentally.
#
# Scoped to `-p derec-library` for wasm32: the workspace also holds a host-only
# e2e-test binary that does not build for that target.
_docs:
	$(call section,"Documentation")
	RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
	RUSTDOCFLAGS="-D warnings" cargo doc -p derec-library --no-deps --features serde
	RUSTDOCFLAGS="-D warnings" cargo doc -p derec-types --no-deps --features serde
	RUSTDOCFLAGS="-D warnings" cargo doc -p derec-primitives --no-deps --features serde
	RUSTDOCFLAGS="-D warnings" cargo doc -p derec-primitives --no-deps \
	    --target wasm32-unknown-unknown
	RUSTDOCFLAGS="-D warnings" cargo doc -p derec-library --no-deps \
	    --target wasm32-unknown-unknown

_test-rust:
	$(call section,"Rust tests")
	cargo test --workspace
	cargo test -p derec-library --features serde
	cargo test -p derec-interop --features ffi
	cargo test -p derec-types --features serde
	cargo test -p derec-primitives --features serde
# `derec-proto`'s descriptor tests are gated behind a default-off feature, and
# the only crate that enables it does so as a build-dependency. The feature
# resolver keeps build-dependency features separate from normal ones, so
# `--workspace` compiles that test file to zero tests. It needs its own run.
	cargo test -p derec-proto --features descriptor
# Wire compatibility with released versions. Its own workspace: the
# releases share package names with the in-tree crates.
	cd $(ROOT)/compat-tests && cargo test

# Storage plugins run against a real Postgres in a throwaway container, torn
# down whether the tests pass or not.
_test-plugins:
	$(call section,"Storage plugins")
	cd $(ROOT)/e2e-tests/postgres-sqlx && PG_SQLX_PORT=$(PG_SQLX_PORT) docker compose up -d --wait && \
	  { (cd $(abspath $(ROOT)) && DATABASE_URL=$(PG_SQLX_URL) cargo test -p derec-postgres-sqlx); rc=$$?; docker compose down; exit $$rc; }

# The Rust e2e suites are binaries: `cargo test` compiles them and runs
# zero tests, so only `cargo run` exercises them. The SQL crates are outside
# the workspace and need their own runs. Postgres runs in a throwaway
# container (tmpfs data dir), torn down whether the suite passes or not.
_e2e-rust:
	$(call section,"Rust binding e2e")
	cd $(ROOT) && cargo run -p derec-rust-e2e-test
	$(call section,"gRPC transport e2e")
	cd $(ROOT) && cargo run -p derec-grpc-transport-e2e-test
	$(call section,"SQLite e2e")
	cd $(ROOT)/e2e-tests/sqlite && cargo run
	$(call section,"Postgres e2e")
	cd $(ROOT)/e2e-tests/postgres && docker compose up -d --wait && \
	  { cargo run; rc=$$?; docker compose down; exit $$rc; }
	$(call section,"Postgres (sqlx plugin) e2e")
	cd $(ROOT)/e2e-tests/postgres-sqlx && PG_SQLX_PORT=$(PG_SQLX_PORT) docker compose up -d --wait && \
	  { DATABASE_URL=$(PG_SQLX_URL) cargo run; rc=$$?; docker compose down; exit $$rc; }

_build:
	$(call section,"Native build")
	cargo build --release -p derec-interop --features ffi

_packages: _build
	$(call section,"Packaging: nodejs")
	node $(ROOT)/scripts/prepare-nodejs-package.mjs
	$(call section,"Packaging: web")
	node $(ROOT)/scripts/prepare-web-package.mjs
	$(call section,"Packaging: dotnet")
	$(ROOT)/scripts/prepare-dotnet-package.sh
	$(call section,"Packaging: go")
	$(ROOT)/scripts/prepare-go-package.sh
	$(call section,"Packaging: react-native")
	$(ROOT)/scripts/prepare-react-native-package.sh

# Each packaging script embeds the schema bundle by hand; nothing forces a
# script that forgets to copy it to fail loudly on its own (the .NET csproj's
# wildcard `Include`, for one, silently expands to zero items). Runs after
# `_packages` so it inspects what was actually staged and packed, not what
# was meant to be.
_test-packaging: _packages
	$(call section,"Packaging: schema bundle assertions")
	$(ROOT)/scripts/test-schema-bundle.sh
	$(ROOT)/scripts/test-go-schema-freshness.sh
	$(ROOT)/scripts/test-npm-schema-packaging.sh
	$(ROOT)/scripts/test-dotnet-schema-packaging.sh
	$(ROOT)/scripts/test-react-native-schema-packaging.sh
	$(call section,"Packaging: no build-machine paths")
	$(ROOT)/scripts/test-no-build-paths.sh

# Tests that need the built artifacts: Go loads the freshly staged shared
# library, and the C++ harness links the release staticlib.
_test-native: _packages
	$(call section,"Go tests")
	# `-count=1` disables the test cache. The wire-golden test reads
	# library/tests/fixtures/wire_golden.json via os.ReadFile at run time, a
	# file Go's build graph does not see, so a cached run can report a stale
	# pass after the fixture changes underneath it.
	cd $(ROOT)/packages/go && CGO_ENABLED=0 go test -count=1 ./...
	$(call section,"Go binding e2e")
	cd $(ROOT)/e2e-tests/go && CGO_ENABLED=0 go run .
	$(call section,"C++ tests")
	$(ROOT)/packages/react-native/cpp/tests/run_tests.sh
	$(call section,".NET binding e2e")
	cd $(ROOT)/e2e-tests/dotnet && dotnet run --configuration Release
	$(call section,"Node.js binding e2e")
	cd $(ROOT)/e2e-tests/nodejs && ./run_test.sh
	$(call section,"Web binding e2e")
	# Headless Chromium against a served build: the page fetches the `.wasm`
	# over HTTP and runs as an ES module, the path an application takes. The
	# first run downloads the browser.
	$(ROOT)/e2e-tests/web/run_test.sh

_test-js: _packages
	$(call section,"TypeScript tests")
	cd $(ROOT)/packages/react-native && npx tsc --noEmit && npx jest

# The one suite that needs hardware. It is part of `all` on purpose: a release
# that has not run against a real JSI runtime has not been tested, and every
# defect the React Native binding shipped with was invisible to every other
# suite here.
_e2e: _test-native _test-js
	$(call section,"On-device e2e tests")
	$(ROOT)/e2e-tests/react-native/run_test.sh

# The last thing standing between a green build and a wrong publish: every
# staged artifact, and every version the crates pin each other by, must report
# the version `get-version.sh` resolved. Runs after `_packages` so it reads
# what was actually built rather than what was meant to be.
#
# The Go module tag is the sole exception. Go has no manifest to inspect, and
# the tag is pushed after publishing, so it is reported as a warning rather
# than failing a build that is otherwise ready.
_verify-versions: _packages
	$(call section,"Version consistency")
	@$(ROOT)/scripts/verify-versions.sh
