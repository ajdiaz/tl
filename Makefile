.PHONY: all build debug test lint doc man completions install uninstall clean

PREFIX ?= /usr/local
BINDIR  = $(DESTDIR)$(PREFIX)/bin
MANDIR  = $(DESTDIR)$(PREFIX)/share/man/man1

all: build

build:
	cargo build --release

debug:
	cargo build

test:
	cargo test

lint:
	cargo clippy --all-targets --all-features -- -D warnings
	cargo fmt --check

fmt:
	cargo fmt

doc:
	cargo doc --no-deps

man:
	mkdir -p man
	@echo "see man/tl.1 (kept in sync manually)"

completions:
	@echo "see completions/tl.{bash,zsh,fish} (kept in sync manually)"

install: build
	install -d $(BINDIR) $(MANDIR)
	install -m 0755 target/release/tl $(BINDIR)/tl
	install -m 0644 man/tl.1 $(MANDIR)/tl.1

uninstall:
	rm -f $(BINDIR)/tl $(MANDIR)/tl.1

clean:
	cargo clean
