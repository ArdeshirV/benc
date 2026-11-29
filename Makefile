CC ?= cc
CFLAGS ?= -O2 -std=c99 -Wall -Wextra -Wpedantic

all: benc

libbenc/libbenc.a:
	$(MAKE) -C libbenc

benc: libbenc/libbenc.a
	$(CC) $(CFLAGS) -Ilibbenc/include -o benc cli/src/main.c -Llibbenc -lbenc

clean:
	$(MAKE) -C libbenc clean
	rm -f benc

test: benc
	sh tests/run_tests.sh ./benc

native-optimized:
	$(MAKE) -C libbenc CFLAGS="-O3 -march=native -std=c99 -Wall -Wextra -Wpedantic -Iinclude -Iinclude/benc -Isrc"
	$(CC) -O3 -march=native -std=c99 -Wall -Wextra -Wpedantic -Ilibbenc/include -o benc cli/src/main.c -Llibbenc -lbenc

all-platforms:
	@echo "Building native..."
	$(MAKE) clean && $(MAKE)
	@echo "Done."

.PHONY: all clean test native-optimized all-platforms
