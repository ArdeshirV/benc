VERSION := $(shell cat VERSION)
TARGET ?= native
CC ?= cc
CFLAGS ?= -O3 -std=c99 -Wall -Wextra -Wpedantic
AR ?= ar
ifeq ($(TARGET),windows-arm64)
    AR := aarch64-w64-mingw32-ar
endif
ifeq ($(TARGET),windows-arm)
    AR := armv7-w64-mingw32-ar
endif

# Toolchain selection per target
ifeq ($(TARGET),linux-x86)
    CC := i686-linux-gnu-gcc
    CFLAGS += -m32
endif
ifeq ($(TARGET),linux-amd64)
    CC := x86_64-linux-gnu-gcc
endif
ifeq ($(TARGET),linux-arm)
    CC := arm-linux-gnueabihf-gcc
endif
ifeq ($(TARGET),linux-arm64)
    CC := aarch64-linux-gnu-gcc
endif
ifeq ($(TARGET),termux-arm)
    CC := armv7a-linux-androideabi21-clang
endif
ifeq ($(TARGET),termux-arm64)
    CC := aarch64-linux-android21-clang
endif
ifeq ($(TARGET),termux-amd64)
    CC := x86_64-linux-android21-clang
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
    AR := armv7-w64-mingw32-ar
    CFLAGS += --target=armv7-w64-windows-gnu -DBENC_STATIC
endif
ifeq ($(TARGET),windows-arm64)
    CC := aarch64-w64-mingw32-gcc
    AR := aarch64-w64-mingw32-ar
    CFLAGS += --target=aarch64-w64-windows-gnu -DBENC_STATIC
endif
ifeq ($(TARGET),macos-arm64)
    CC := arm64-apple-darwin24.1-clang
endif
ifeq ($(TARGET),macos-amd64)
    CC := x86_64-apple-darwin24.1-clang
endif
ifeq ($(TARGET),macos-universal)
    # handled by lipo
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
ifeq ($(TARGET),bsd-x86)
    CC := i686-linux-gnu-gcc
endif
ifeq ($(TARGET),bsd-arm)
    CC := arm-linux-gnueabihf-gcc
endif
ifeq ($(TARGET),bsd-arm64)
    CC := aarch64-linux-gnu-gcc
endif
ifeq ($(TARGET),bsd-amd64)
    CC := clang
endif
ifeq ($(TARGET),native)
    CC ?= cc
endif

BUILD_DIR := build/$(TARGET)
DIST_DIR := dist/$(TARGET)

VENDOR = vendor/kyber

SRCS = src/benc.c src/benc_api.c src/benc_crypto.c src/benc_codecs.c src/benc_tar.c src/benc_kem.c \
       $(VENDOR)/kem.c $(VENDOR)/indcpa.c $(VENDOR)/polyvec.c $(VENDOR)/poly.c \
       $(VENDOR)/ntt.c $(VENDOR)/reduce.c $(VENDOR)/cbd.c $(VENDOR)/verify.c \
       $(VENDOR)/fips202.c $(VENDOR)/symmetric-shake.c $(VENDOR)/randombytes.c

OBJS = $(patsubst %.c,$(BUILD_DIR)/%.o,$(SRCS))

INCLUDES = -Iinclude -Iinclude/benc -Isrc -Ivendor/kyber

LIBRARY := $(DIST_DIR)/libbenc.a

$(BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

$(LIBRARY): $(OBJS)
	@mkdir -p $(DIST_DIR)
	$(AR) rcs $@ $(OBJS)

all: $(LIBRARY)

# Named targets
linux-x86 linux-amd64 linux-arm linux-arm64 termux-arm termux-arm64 termux-amd64 windows-x86 windows-amd64 windows-arm windows-arm64 macos-arm64 macos-amd64 android-arm android-arm64 android-amd64:
	$(MAKE) TARGET=$@

macos-universal:
	$(MAKE) TARGET=macos-arm64
	$(MAKE) TARGET=macos-amd64
	lipo -create dist/macos-arm64/libbenc.a dist/macos-amd64/libbenc.a -output dist/macos-universal/libbenc.a 2>/dev/null || true

clean:
	rm -rf build dist

.PHONY: all clean linux-x86 linux-amd64 linux-arm linux-arm64 termux-arm termux-arm64 termux-amd64 windows-x86 windows-amd64 windows-arm windows-arm64 macos-arm64 macos-amd64 macos-universal android-arm android-arm64 android-amd64 bsd-x86 bsd-amd64 bsd-arm bsd-arm64 bsd-amd64
