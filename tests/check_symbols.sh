#!/bin/sh
# Verify every public symbol in api_symbols.txt is exported by the built library.
# Usage: sh tests/check_symbols.sh <libbenc.a>
set -e
LIB="$1"
[ -f "$LIB" ] || { echo "missing library: $LIB" >&2; exit 2; }
fail=0
while IFS= read -r sym; do
    [ -z "$sym" ] && continue
    if ! nm -g --defined-only "$LIB" 2>/dev/null | awk -v s="$sym" '$2=="T" && $3==s {found=1} END{exit !found}'; then
        echo "MISSING: $sym" >&2
        fail=1
    fi
done < "$(dirname "$0")/../api_symbols.txt"
if [ "$fail" = 0 ]; then echo "api symbol snapshot OK ($(grep -c . "$(dirname "$0")/../api_symbols.txt") symbols)"; fi
exit $fail
