CC ?= cc
CFLAGS ?= -O2 -std=c99 -Wall -Wextra -Wpedantic
WLIBS ?=
TARGET ?= native

LIBBENC := libbenc/dist/$(TARGET)/libbenc.a
BUILD := build/$(TARGET)
BENC := $(BUILD)/benc

ifeq ($(filter windows-%,$(TARGET)),windows-%)
    BENC := $(BUILD)/benc.exe
endif

all: $(BENC)

$(LIBBENC):
	$(MAKE) -C libbenc TARGET=$(TARGET)

$(BUILD)/benc $(BUILD)/benc.exe: $(LIBBENC) cli/src/main.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Ilibbenc/include -o $@ cli/src/main.c -Llibbenc/dist/$(TARGET) -lbenc $(WLIBS)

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

.PHONY: all clean test native-optimized linux-x86 linux-amd64 linux-arm linux-arm64 termux-arm termux-arm64 termux-amd64 windows-x86 windows-amd64 windows-arm windows-arm64 macos-arm64 macos-amd64 macos-universal android-arm android-arm64 android-amd64
