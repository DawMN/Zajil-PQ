# Makefile — Zajil cross-platform build
# Builds release binaries for Linux (host) and Windows (cross-compiled),
# then packages both into dist/.
#
# Windows linking needs x86_64-w64-mingw32-gcc on PATH. If you don't have
# root (no apt install mingw-w64), you can extract the mingw debs into a
# local prefix instead:
#   mkdir -p /tmp/mingw-debs && cd /tmp/mingw-debs
#   apt-get download binutils-mingw-w64-x86-64 gcc-mingw-w64-x86-64 \
#       gcc-mingw-w64-x86-64-posix gcc-mingw-w64-x86-64-posix-runtime \
#       gcc-mingw-w64-x86-64-win32 gcc-mingw-w64-x86-64-win32-runtime \
#       gcc-mingw-w64-base mingw-w64-common mingw-w64-x86-64-dev
#   for f in *.deb; do dpkg -x "$f" ~/.mingw-root; done
#   mkdir -p ~/.mingw-bin && cd ~/.mingw-bin
#   for t in gcc cpp g++ ar ranlib nm objcopy objdump strip dlltool; do \
#     ln -sf ~/.mingw-root/usr/bin/x86_64-w64-mingw32-$t-posix \
#            x86_64-w64-mingw32-$t; done
# then add ~/.mingw-bin to PATH (the check-env target below picks it up).

export PATH := $(HOME)/.mingw-bin:$(HOME)/.cargo/bin:$(PATH)

LINUX_TARGET ?= x86_64-unknown-linux-gnu
WIN_TARGET   ?= x86_64-pc-windows-gnu
WIN_LINKER   ?= x86_64-w64-mingw32-gcc
DIST         := dist
BINS         := Zajil-server Zajil-client

CARGO := cargo

.PHONY: all build-linux build-windows dist test clean help check-env

all: build-linux build-windows dist

help:
	@echo "Zajil build targets:"
	@echo "  make all            - build both platforms + package into dist/"
	@echo "  make build-linux    - release build for host Linux ($(LINUX_TARGET))"
	@echo "  make build-windows  - cross-compile for Windows ($(WIN_TARGET))"
	@echo "  make dist           - package binaries into $(DIST)/"
	@echo "  make test           - run workspace test suite"
	@echo "  make clean          - remove build artifacts and dist/"

check-env:
	@command -v $(CARGO) >/dev/null 2>&1 || { echo "ERROR: cargo not found. Install rustup."; exit 1; }
	@rustup target list --installed | grep -q $(WIN_TARGET) || { \
		echo "Adding rust target $(WIN_TARGET)..."; \
		rustup target add $(WIN_TARGET); }
	@command -v $(WIN_LINKER) >/dev/null 2>&1 || { \
		echo "ERROR: $(WIN_LINKER) not found on PATH."; \
		echo "Install mingw-w64 (sudo apt install mingw-w64) or see the"; \
		echo "local-prefix extraction recipe at the top of this Makefile."; \
		exit 1; }

build-linux: check-env
	$(CARGO) build --release --workspace --target $(LINUX_TARGET)

build-windows: check-env
	CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=$(WIN_LINKER) \
		$(CARGO) build --release --workspace --target $(WIN_TARGET)

dist: | $(DIST)
	@for b in $(BINS); do \
		strip target/$(LINUX_TARGET)/release/$$b; \
	done
	tar -czf $(DIST)/zajil-linux-$(LINUX_TARGET).tar.gz \
		-C target/$(LINUX_TARGET)/release $(BINS) \
		-C $(CURDIR) README.md
	cd target/$(WIN_TARGET)/release && \
		zip -q $(CURDIR)/$(DIST)/zajil-windows-x86_64.zip \
			$(addsuffix .exe,$(BINS)) $(CURDIR)/README.md
	@echo "=== dist/ ==="
	@ls -lh $(DIST)

$(DIST):
	mkdir -p $(DIST)

test:
	$(CARGO) test --workspace --release

clean:
	$(CARGO) clean
	rm -rf $(DIST)
