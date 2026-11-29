CC ?= cc
CFLAGS ?= -O2 -std=c99 -Wall -Wextra -Wpedantic

# Platform -> (CC, ARCH)
# Native build
all: benc

libbenc/libbenc.a:
	$(MAKE) -C libbenc PLATFORM=native

benc: libbenc/libbenc.a
	$(CC) $(CFLAGS) -Ilibbenc/include -o benc cli/src/main.c -Llibbenc -lbenc

clean:
	$(MAKE) -C libbenc clean
	rm -f benc

test: benc
	sh tests/run_tests.sh ./benc

native-optimized:
	$(MAKE) -C libbenc PLATFORM=native CFLAGS="-O3 -march=native -std=c99 -Wall -Wextra -Wpedantic"
	$(CC) -O3 -march=native -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o benc cli/src/main.c -Llibbenc -lbenc

# Cross-platform targets: build libbenc for that platform, then link benc
define PLATFORM_TARGET
$1:
	$$(MAKE) -C libbenc PLATFORM=$1
	$$(CC) $$(CFLAGS) -Ilibbenc/include -o build/$1/benc cli/src/main.c -Llibbenc/build/$1 -lbenc 2>/dev/null || echo "skipped (toolchain not available)"
endef

PLATFORMS = linux-x86 linux-amd64 linux-arm linux-arm64 termux-arm64 termux-arm termux-amd64 windows-x86 windows-amd64 windows-arm windows-arm64 macos-arm64 macos-amd64 macos-universal

$(foreach p,$(PLATFORMS),$(eval $(call PLATFORM_TARGET,$(p))))

all-platforms:
	@for p in $(PLATFORMS); do \
		echo "Building $$p..."; \
		$(MAKE) $$p 2>&1 | tail -1; \
	done
	@echo "Done."

.PHONY: all clean test native-optimized all-platforms
