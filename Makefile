CC ?= cc
CFLAGS ?= -O2 -std=c99 -Wall -Wextra -Wpedantic
TARGET ?= native

LIBBENC := libbenc/dist/$(TARGET)/libbenc.a
BUILD := build/$(TARGET)
BENC := $(BUILD)/benc

# Windows executable extension
ifeq ($(filter windows-%,$(TARGET)),windows-%)
    BENC := $(BUILD)/benc.exe
endif

all: $(BENC)

$(LIBBENC):
	$(MAKE) -C libbenc TARGET=$(TARGET)

$(BUILD)/benc $(BUILD)/benc.exe: $(LIBBENC) cli/src/main.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Ilibbenc/include -o $@ cli/src/main.c -Llibbenc/dist/$(TARGET) -lbenc

clean:
	$(MAKE) -C libbenc TARGET=$(TARGET) clean
	rm -rf build

test: $(BENC)
	sh tests/run_tests.sh $(BENC)

.PHONY: all clean test
