CC ?= cc
CFLAGS ?= -O3 -std=c99 -Wall -Wextra -Wpedantic
TARGET ?= native
LLD64 := "$(CURDIR)/scripts/ld64.lld"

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
    CFLAGS += -DBENC_STATIC
endif
ifeq ($(TARGET),windows-amd64)
    CC := x86_64-w64-mingw32-gcc
    CFLAGS += -DBENC_STATIC
endif
ifeq ($(TARGET),windows-arm)
    CC := armv7-w64-mingw32-gcc
    CFLAGS += --target=armv7-w64-windows-gnu -DBENC_STATIC
endif
ifeq ($(TARGET),windows-arm64)
    CC := aarch64-w64-mingw32-gcc
    CFLAGS += --target=aarch64-w64-windows-gnu -DBENC_STATIC
endif
ifeq ($(TARGET),macos-arm64)
    CC := arm64-apple-darwin24.1-clang
    WHOLEARCHIVE := -Wl,-force_load,libbenc/dist/macos-arm64/libbenc.a
    LDFLAGS += --ld-path=$(LLD64)
endif
ifeq ($(TARGET),macos-amd64)
    CC := x86_64-apple-darwin24.1-clang
    WHOLEARCHIVE := -Wl,-force_load,libbenc/dist/macos-amd64/libbenc.a
    LDFLAGS += --ld-path=$(LLD64)
endif
ifeq ($(TARGET),bsd-x86)
    CC := i686-linux-gnu-gcc
endif
ifeq ($(TARGET),bsd-amd64)
    CC := clang
endif
ifeq ($(TARGET),bsd-arm)
    CC := arm-linux-gnueabihf-gcc
endif
ifeq ($(TARGET),bsd-arm64)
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
ifeq ($(TARGET),linux-x86)
    CC := i686-linux-gnu-gcc
endif
ifeq ($(TARGET),linux-arm)
    CC := arm-linux-gnueabihf-gcc
endif
ifeq ($(TARGET),linux-arm64)
    CC := aarch64-linux-gnu-gcc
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

all: $(BENC)

$(LIBBENC):
	$(MAKE) -C libbenc TARGET=$(TARGET)

$(BUILD)/%: $(LIBBENC) cli/src/main.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(LDFLAGS) -Ilibbenc/include -o $@ cli/src/main.c $(WHOLEARCHIVE) -Llibbenc/dist/$(TARGET) -lbenc $(WLIBS)

clean:
	$(MAKE) -C libbenc TARGET=$(TARGET) clean
	rm -rf build

test: $(BENC)
	sh tests/run_tests.sh $(BENC)

macos-universal:
	$(MAKE) TARGET=macos-arm64
	$(MAKE) TARGET=macos-amd64
	@mkdir -p build/macos-universal
	x86_64-apple-darwin24.1-lipo -create build/macos-arm64/benc build/macos-amd64/benc -output build/macos-universal/benc
	@echo "Universal binary created"

native-optimized:
	$(MAKE) -C libbenc TARGET=native CFLAGS="-O3 -march=native -std=c99 -Wall -Wextra -Wpedantic"
	$(CC) -O3 -march=native -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o build/native/benc cli/src/main.c -Llibbenc/dist/native -lbenc


linux-x86:
	$(MAKE) TARGET=linux-x86

linux-amd64:
	$(MAKE) TARGET=linux-amd64

linux-arm:
	$(MAKE) TARGET=linux-arm

linux-arm64:
	$(MAKE) TARGET=linux-arm64

termux-arm:
	$(MAKE) TARGET=termux-arm

termux-arm64:
	$(MAKE) TARGET=termux-arm64

termux-amd64:
	$(MAKE) TARGET=termux-amd64

windows-x86:
	$(MAKE) TARGET=windows-x86

windows-amd64:
	$(MAKE) TARGET=windows-amd64

windows-arm:
	$(MAKE) TARGET=windows-arm

windows-arm64:
	$(MAKE) TARGET=windows-arm64

macos-arm64:
	$(MAKE) TARGET=macos-arm64

macos-amd64:
	$(MAKE) TARGET=macos-amd64

android-arm:
	$(MAKE) TARGET=android-arm

android-arm64:
	$(MAKE) TARGET=android-arm64

android-amd64:
	$(MAKE) TARGET=android-amd64

all-platforms:
	@for p in linux-x86 linux-amd64 linux-arm linux-arm64 termux-arm termux-arm64 termux-amd64 windows-x86 windows-amd64 windows-arm windows-arm64 macos-arm64 macos-amd64 macos-universal android-arm android-arm64 android-amd64 bsd-x86 bsd-amd64 bsd-arm bsd-arm64 native; do \
		printf '  %-16s ' "$$p"; \
		if [ "$$p" = "macos-universal" ]; then \
			ok=0; $(MAKE) --no-print-directory macos-universal >/dev/null 2>&1 && ok=1; \
		else \
			ok=0; $(MAKE) --no-print-directory TARGET=$$p >/dev/null 2>&1 && ok=1; \
		fi; \
		if [ "$$ok" = 1 ]; then echo "built"; else echo "skipped (toolchain not available)"; fi; \
	done
	@echo "Done."

.PHONY: all clean test native-optimized all-platforms macos-universal linux-x86 linux-amd64 linux-arm linux-arm64 termux-arm termux-arm64 termux-amd64 windows-x86 windows-amd64 windows-arm windows-arm64 macos-arm64 macos-amd64 android-arm android-arm64 android-amd64

bsd-amd64:
	$(MAKE) TARGET=bsd-amd64

bsd-x86:
	$(MAKE) TARGET=bsd-x86

bsd-arm:
	$(MAKE) TARGET=bsd-arm

bsd-arm64:
	$(MAKE) TARGET=bsd-arm64
