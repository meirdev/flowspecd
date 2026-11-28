.PHONY: fmt fix compile-musl test test-xdp test-e2e

fmt:
	cargo +nightly fmt

fix:
	__CARGO_FIX_YOLO=1 cargo +nightly fix

compile-musl:
	cargo build --target x86_64-unknown-linux-musl --release

test:
	cargo test

# Runs the XDP program in the kernel on crafted packets (BPF_PROG_TEST_RUN).
# Needs root. The test binary is built as the current user and only run
# with sudo, so nothing in target/ ends up owned by root.
test-xdp:
	cargo test --no-run
	sudo $$(cargo test --no-run 2>&1 | grep -o 'target/debug/deps/flowspecd-[0-9a-f]*' | tail -1) \
		kernel_tests --ignored --test-threads=1 --nocapture

# Runs flowspecd against real BGP implementations on loopback (no root).
# Needs gobgpd/gobgp and exabgp on PATH, or GOBGP_DIR / EXABGP_BIN set;
# the tests for a missing one are skipped.
test-e2e:
	cargo build
	cd tests/e2e && python3 -m unittest -v
