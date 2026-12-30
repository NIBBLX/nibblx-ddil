.PHONY: all clean test test-asan bench fec crdt wire ddild

all: fec crdt wire ddild

fec:
	$(MAKE) -C core-fec

crdt:
	$(MAKE) -C core-crdt

wire:
	$(MAKE) -C core-wire

ddild: fec crdt wire
	cd ddild && RUSTFLAGS="-D warnings" cargo build --release

test: all
	$(MAKE) -C core-fec test
	$(MAKE) -C core-crdt test
	$(MAKE) -C core-wire test
	cd ddild && RUSTFLAGS="-D warnings" cargo test --release
	./ddild/target/release/ddild self-test

test-asan:
	$(MAKE) -C core-fec test-asan
	$(MAKE) -C core-crdt test-asan
	$(MAKE) -C core-wire test-asan

bench: all
	./ddild/target/release/ddild chaos-bench

clean:
	$(MAKE) -C core-fec clean
	$(MAKE) -C core-crdt clean
	$(MAKE) -C core-wire clean
	cd ddild && cargo clean
