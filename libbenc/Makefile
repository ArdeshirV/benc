# libbenc - self-contained library
VERSION := $(shell cat VERSION)
CC ?= cc
CFLAGS ?= -O2 -std=c99 -Wall -Wextra -Wpedantic
AR ?= ar
PLATFORM ?= native
BUILD := build/$(PLATFORM)
VENDOR = vendor/kyber

SRCS = src/benc.c src/benc_codecs.c src/benc_tar.c src/benc_kem.c \
       $(VENDOR)/kem.c $(VENDOR)/indcpa.c $(VENDOR)/polyvec.c $(VENDOR)/poly.c \
       $(VENDOR)/ntt.c $(VENDOR)/reduce.c $(VENDOR)/cbd.c $(VENDOR)/verify.c \
       $(VENDOR)/fips202.c $(VENDOR)/symmetric-shake.c $(VENDOR)/randombytes.c

OBJS = $(patsubst %.c,$(BUILD)/%.o,$(SRCS))

INCLUDES = -Iinclude -Iinclude/benc -Isrc

all: library

$(BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

libbenc.a: $(OBJS)
	ar rcs $@ $(OBJS)

library: libbenc.a
	@mkdir -p dist/libbenc/include/benc dist/libbenc/lib
	@cp include/benc/*.h dist/libbenc/include/benc/
	@cp libbenc.a dist/libbenc/lib/
	@echo "Library built: dist/libbenc"

clean:
	rm -rf build dist *.a src/*.o vendor/kyber/*.o

test:
	@echo "Library tests not yet implemented"

.PHONY: all library clean test
