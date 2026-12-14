.PHONY: fmt lint compile-musl test test-xdp test-e2e

fmt:
	cargo fmt

# What CI checks besides the tests: formatting, and no clippy warnings
# with and without the xdp feature
lint:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	cargo clippy --all-targets --features xdp -- -D warnings

compile-musl:
	cargo build --target $(shell uname -m)-unknown-linux-musl --release

test:
	cargo test --features xdp

# Runs the XDP program in the kernel on crafted packets (BPF_PROG_TEST_RUN).
# Needs root. The test binary is built as the current user and only run
# with sudo, so nothing in target/ ends up owned by root. Its path is taken
# from cargo's JSON output, which is the same whatever the terminal, the
# colour setting or the cargo version.
test-xdp:
	cargo test --features xdp --no-run
	@binary=$$(cargo test --features xdp --no-run --message-format=json 2>/dev/null \
		| grep -o '"executable":"[^"]*"' | tail -1 | cut -d'"' -f4); \
	if [ -z "$$binary" ]; then echo "test-xdp: cannot find the test binary" >&2; exit 1; fi; \
	echo "sudo $$binary kernel_tests"; \
	sudo "$$binary" kernel_tests --ignored --test-threads=1 --nocapture

# Runs flowspecd against real BGP implementations on loopback (no root).
# Needs gobgpd/gobgp and exabgp on PATH, or GOBGP_DIR / EXABGP_BIN set;
# the tests for a missing one are skipped.
test-e2e:
	cargo build
	cd tests/e2e && python3 -m unittest -v
