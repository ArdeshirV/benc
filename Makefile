CC ?= cc
CFLAGS ?= -O2 -std=c99 -Wall -Wextra -Wpedantic

# Cross-compile variables
LINUX_CC ?= gcc
LINUX_386_CC ?= i686-linux-gnu-gcc
LINUX_AMD64_CC ?= x86_64-linux-gnu-gcc
LINUX_ARM_CC ?= arm-linux-gnueabihf-gcc
LINUX_ARM64_CC ?= aarch64-linux-gnu-gcc
MACOS_CC ?= cc
MACOS_AMD64_CC ?= x86_64-apple-darwin-gcc
MACOS_ARM64_CC ?= aarch64-apple-darwin-gcc
TERMUX_CC ?= aarch64-linux-android21-clang
TERMUX_ARM_CC ?= armv7a-linux-androideabi21-clang
TERMUX_AMD64_CC ?= x86_64-linux-android21-clang
WIN64_CC ?= x86_64-w64-mingw32-gcc
WIN32_CC ?= i686-w64-mingw32-gcc
WINARM_CC ?= armv7-w64-mingw32-gcc
WINARM64_CC ?= aarch64-w64-mingw32-gcc

LIBBENC_SRCS = libbenc/src/benc.c libbenc/src/benc_codecs.c libbenc/src/benc_tar.c \
               libbenc/src/benc_kem.c libbenc/include/benc/benc_platform.h \
               libbenc/vendor/kyber/kem.c libbenc/vendor/kyber/indcpa.c \
               libbenc/vendor/kyber/polyvec.c libbenc/vendor/kyber/poly.c \
               libbenc/vendor/kyber/ntt.c libbenc/vendor/kyber/reduce.c \
               libbenc/vendor/kyber/cbd.c libbenc/vendor/kyber/verify.c \
               libbenc/vendor/kyber/fips202.c libbenc/vendor/kyber/symmetric-shake.c \
               libbenc/vendor/kyber/randombytes.c

all: benc

libbenc/libbenc.a:
	$(MAKE) -C libbenc

benc: libbenc/libbenc.a
	$(CC) $(CFLAGS) -Ilibbenc/include -o benc cli/src/main.c -Llibbenc -lbenc

# Platform targets (build if toolchain available)
linux-x86:
	@command -v $(LINUX_386_CC) >/dev/null 2>&1 || { echo "skipped (toolchain not available)"; exit 0; }
	@mkdir -p build/linux-x86
	@$(LINUX_386_CC) -O2 -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o build/linux-x86/benc cli/src/main.c -Llibbenc -lbenc

linux-amd64:
	@command -v $(LINUX_AMD64_CC) >/dev/null 2>&1 || { echo "skipped (toolchain not available)"; exit 0; }
	@mkdir -p build/linux-amd64
	@$(LINUX_AMD64_CC) -O2 -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o build/linux-amd64/benc cli/src/main.c -Llibbenc -lbenc

linux-arm:
	@command -v $(LINUX_ARM_CC) >/dev/null 2>&1 || { echo "skipped (toolchain not available)"; exit 0; }
	@mkdir -p build/linux-arm
	@$(LINUX_ARM_CC) -O2 -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o build/linux-arm/benc cli/src/main.c -Llibbenc -lbenc

linux-arm64:
	@command -v $(LINUX_ARM64_CC) >/dev/null 2>&1 || { echo "skipped (toolchain not available)"; exit 0; }
	@mkdir -p build/linux-arm64
	@$(LINUX_ARM64_CC) -O2 -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o build/linux-arm64/benc cli/src/main.c -Llibbenc -lbenc

termux-arm64:
	@command -v $(TERMUX_CC) >/dev/null 2>&1 || { echo "skipped (toolchain not available)"; exit 0; }
	@mkdir -p build/termux-arm64
	@$(TERMUX_CC) -O2 -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o build/termux-arm64/benc cli/src/main.c -Llibbenc -lbenc

termux-arm:
	@command -v $(TERMUX_ARM_CC) >/dev/null 2>&1 || { echo "skipped (toolchain not available)"; exit 0; }
	@mkdir -p build/termux-arm
	@$(TERMUX_ARM_CC) -O2 -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o build/termux-arm/benc cli/src/main.c -Llibbenc -lbenc

termux-amd64:
	@command -v $(TERMUX_AMD64_CC) >/dev/null 2>&1 || { echo "skipped (toolchain not available)"; exit 0; }
	@mkdir -p build/termux-amd64
	@$(TERMUX_AMD64_CC) -O2 -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o build/termux-amd64/benc cli/src/main.c -Llibbenc -lbenc

windows-x86:
	@command -v $(WIN32_CC) >/dev/null 2>&1 || { echo "skipped (toolchain not available)"; exit 0; }
	@mkdir -p build/windows-x86
	@$(WIN32_CC) -O2 -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o build/windows-x86/benc.exe cli/src/main.c -Llibbenc -lbenc

windows-amd64:
	@command -v $(WIN64_CC) >/dev/null 2>&1 || { echo "skipped (toolchain not available)"; exit 0; }
	@mkdir -p build/windows-amd64
	@$(WIN64_CC) -O2 -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o build/windows-amd64/benc.exe cli/src/main.c -Llibbenc -lbenc

windows-arm:
	@command -v $(WINARM_CC) >/dev/null 2>&1 || { echo "skipped (toolchain not available)"; exit 0; }
	@mkdir -p build/windows-arm
	@$(WINARM_CC) -O2 -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o build/windows-arm/benc.exe cli/src/main.c -Llibbenc -lbenc

windows-arm64:
	@command -v $(WINARM64_CC) >/dev/null 2>&1 || { echo "skipped (toolchain not available)"; exit 0; }
	@mkdir -p build/windows-arm64
	@$(WINARM64_CC) -O2 -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o build/windows-arm64/benc.exe cli/src/main.c -Llibbenc -lbenc

macos-arm64:
	@command -v $(MACOS_ARM64_CC) >/dev/null 2>&1 || { echo "skipped (toolchain not available)"; exit 0; }
	@mkdir -p build/macos-arm64
	@$(MACOS_ARM64_CC) -O2 -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o build/macos-arm64/benc cli/src/main.c -Llibbenc -lbenc

macos-amd64:
	@command -v $(MACOS_AMD64_CC) >/dev/null 2>&1 || { echo "skipped (toolchain not available)"; exit 0; }
	@mkdir -p build/macos-amd64
	@$(MACOS_AMD64_CC) -O2 -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o build/macos-amd64/benc cli/src/main.c -Llibbenc -lbenc

macos-universal:
	@echo "macos-universal requires lipo; build macos-arm64 and macos-amd64 separately"

clean:
	$(MAKE) -C libbenc clean
	rm -f benc
	rm -rf build

test: benc
	sh tests/run_tests.sh ./benc

native-optimized:
	$(MAKE) -C libbenc CFLAGS="-O3 -march=native -std=c99 -Wall -Wextra -Wpedantic -Iinclude -Iinclude/benc -Isrc"
	$(CC) -O3 -march=native -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o benc cli/src/main.c -Llibbenc -lbenc

all-platforms:
	@echo "Building native platform..."
	@$(MAKE) clean >/dev/null 2>&1; $(MAKE) >/dev/null 2>&1 && echo "  native          built" || echo "  native          FAILED"
	@echo "Cross-compilation requires platform-specific toolchains and libbenc builds."
	@echo "Done."

.PHONY: all clean test native-optimized all-platforms linux-x86 linux-amd64 linux-arm linux-arm64 termux-arm64 termux-arm termux-amd64 windows-x86 windows-amd64 windows-arm windows-arm64 macos-arm64 macos-amd64 macos-universal
