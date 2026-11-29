CC ?= cc
CFLAGS ?= -O2 -std=c99 -Wall -Wextra -Wpedantic
WLIBS ?=
TARGET ?= native

# Toolchain selection for cross-compilation
ifeq ($(TARGET),linux-x86)
    CC := i686-linux-gnu-gcc
endif
ifeq ($(TARGET),linux-arm)
    CC := arm-linux-gnueabihf-gcc
endif
ifeq ($(TARGET),linux-arm64)
    CC := aarch64-linux-gnu-gcc
endif
ifeq ($(TARGET),termux-arm64)
    CC := aarch64-linux-android21-clang
endif
ifeq ($(TARGET),termux-arm)
    CC := armv7a-linux-androideabi21-clang
endif
ifeq ($(TARGET),termux-amd64)
    CC := x86_64-linux-android21-clang
endif
ifeq ($(TARGET),windows-x86)
    CC := i686-w64-mingw32-gcc
endif
ifeq ($(TARGET),windows-amd64)
    CC := x86_64-w64-mingw32-gcc
endif
ifeq ($(TARGET),windows-arm)
    CC := armv7-w64-mingw32-gcc
endif
ifeq ($(TARGET),windows-arm64)
    CC := aarch64-w64-mingw32-gcc
endif
ifeq ($(TARGET),macos-arm64)
    CC := /home/asohishn/Documents/Apps/Apple/osxcross/target/bin/arm64-apple-darwin24.1-clang
endif
ifeq ($(TARGET),macos-amd64)
    CC := /home/asohishn/Documents/Apps/Apple/osxcross/target/bin/x86_64-apple-darwin24.1-clang
endif
ifeq ($(TARGET),android-arm)
    CC := armv7a-linux-androideabi21-clang
endif
ifeq ($(TARGET),android-arm64)
    CC := aarch64-linux-android21-clang
endif
ifeq ($(TARGET),android-amd64)
    CC := x86_64-linux-android21-clang
endif

LIBBENC := libbenc/dist/$(TARGET)/libbenc.a
BUILD := build/$(TARGET)
BENC := $(BUILD)/benc

ifeq ($(filter windows-%,$(TARGET)),windows-%)
    BENC := $(BUILD)/benc.exe
endif

# Windows system libs
ifneq ($(filter windows-%,$(TARGET)),)
    WLIBS := -lmingw32 -lmingwex -lmsvcrt -lkernel32 -Wl,--image-base,0x400000
    CC := x86_64-w64-mingw32-gcc
else
    WLIBS :=
endif
ifeq ($(TARGET),windows-x86)
    CC := i686-w64-mingw32-gcc
endif
ifeq ($(TARGET),windows-arm)
    CC := armv7-w64-mingw32-gcc
endif
ifeq ($(TARGET),windows-arm64)
    CC := aarch64-w64-mingw32-gcc
endif

ifeq ($(TARGET),windows-x86)
    CC := i686-w64-mingw32-gcc
endif
ifeq ($(TARGET),windows-arm)
    CC := armv7-w64-mingw32-gcc
endif
ifeq ($(TARGET),windows-arm64)
    CC := aarch64-w64-mingw32-gcc
endif

all: $(BENC)

$(LIBBENC):
	$(MAKE) -C libbenc TARGET=$(TARGET)

$(BUILD)/benc $(BUILD)/benc.exe: $(LIBBENC) cli/src/main.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Ilibbenc/include -o $@ cli/src/main.c   -Llibbenc/dist/$(TARGET) -lbenc $(WLIBS)

clean:
	$(MAKE) -C libbenc TARGET=$(TARGET) clean
	rm -rf build

test: $(BENC)
	sh tests/run_tests.sh $(BENC)

# Named platform targets
linux-x86 linux-amd64 linux-arm linux-arm64 termux-arm termux-arm64 termux-amd64 windows-x86 windows-amd64 windows-arm windows-arm64 macos-arm64 macos-amd64 macos-universal android-arm android-arm64 android-amd64:
	$(MAKE) TARGET=$@

native-optimized:
	$(MAKE) -C libbenc TARGET=native CFLAGS="-O3 -march=native -std=c99 -Wall -Wextra -Wpedantic"
	$(CC) -O3 -march=native -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o benc cli/src/main.c -Llibbenc/dist/native -lbenc

macos-universal:
	$(MAKE) macos-arm64
	$(MAKE) macos-amd64
	@mkdir -p build/macos-universal
	/home/asohishn/Documents/Apps/Apple/osxcross/target/bin/x86_64-apple-darwin24.1-lipo -create build/macos-arm64/benc build/macos-amd64/benc -output build/macos-universal/benc
	@echo "Universal binary created"

.PHONY: all clean test native-optimized linux-x86 linux-amd64 linux-arm linux-arm64 termux-arm termux-arm64 termux-amd64 windows-x86 windows-amd64 windows-arm windows-arm64 macos-arm64 macos-amd64 macos-universal android-arm android-arm64 android-amd64

all-platforms:
	@for p in linux-x86 linux-amd64 linux-arm linux-arm64 termux-arm termux-arm64 termux-amd64 windows-x86 windows-amd64 windows-arm windows-arm64 macos-arm64 macos-amd64 macos-universal android-arm android-arm64 android-amd64; do \
		printf '  %-16s ' "$$p"; \
		if $(MAKE) --no-print-directory $$p >/dev/null 2>&1; then echo "built"; \
		else echo "skipped (toolchain not available)"; fi; \
	done
	@$(MAKE) >/dev/null 2>&1 && echo "  native          built" || echo "  native          FAILED"
	@echo "Done."

.PHONY: all-platforms
