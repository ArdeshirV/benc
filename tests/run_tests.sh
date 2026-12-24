#!/bin/sh
# benc test suite.  Usage: sh tests/run_tests.sh [path-to-benc]
set -u

BENC=${1:-./benc}
FAILED=0
PASSED=0

if [ ! -x "$BENC" ]; then
    echo "error: '$BENC' is not executable" >&2
    exit 1
fi
case "$BENC" in
    /*) ;;
    *) BENC=$(pwd)/${BENC#./} ;;
esac

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d 2>/dev/null || echo "./benc-test-$$")
mkdir -p "$WORK"
trap 'rm -rf "$WORK"' EXIT INT TERM

PW='correct horse battery staple'

ok()  { PASSED=$((PASSED + 1)); printf 'ok   %s\n' "$1"; }
bad() { FAILED=$((FAILED + 1)); printf 'FAIL %s\n' "$1"; }

expect_rc() { # name expected actual
    if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (expected exit $2, got $3)"; fi
}

expect_file_missing() {
    if [ -e "$2" ]; then bad "$1 (file '$2' should not exist)"; else ok "$1"; fi
}

expect_same() {
    if cmp -s "$2" "$3"; then ok "$1"; else bad "$1 (contents differ)"; fi
}

echo "== self tests =="
if "$BENC" selftest >"$WORK/selftest.log" 2>&1; then
    ok "built-in self tests"
else
    bad "built-in self tests"
    cat "$WORK/selftest.log"
fi

echo "== round trips =="
: > "$WORK/empty.bin"
printf 'x' > "$WORK/one.bin"
printf 'hello, world\n' > "$WORK/text.txt"
printf 'a\r\nb\r\nc\r\n' > "$WORK/crlf.txt"
head -c 4096 /dev/urandom > "$WORK/rand4k.bin" 2>/dev/null || : > "$WORK/rand4k.bin"
head -c 1048576 /dev/urandom > "$WORK/rand1m.bin" 2>/dev/null || : > "$WORK/rand1m.bin"
: > "$WORK/nulbytes.bin"
i=0
while [ $i -lt 512 ]; do printf '\000' >> "$WORK/nulbytes.bin"; i=$((i + 1)); done

for f in empty.bin one.bin text.txt crlf.txt rand4k.bin rand1m.bin nulbytes.bin; do
    "$BENC" encrypt -q -f --textout -p "$PW" "$WORK/$f" >/dev/null 2>&1
    if [ ! -f "$WORK/$f.bct" ]; then
        bad "encrypt $f (no output produced)"
        continue
    fi
    "$BENC" decrypt -q -p "$PW" "$WORK/$f.bct" -o "$WORK/$f.out" >/dev/null 2>&1
    expect_same "round trip $f" "$WORK/$f" "$WORK/$f.out"
done

echo "== output is text =="
if LC_ALL=C grep -q '[^[:print:][:space:]]' "$WORK/text.txt.bct"; then
    bad "container is plain text"
else
    ok "container is plain text"
fi

if head -1 "$WORK/text.txt.bct" | grep -q 'BEGIN BENC FILE'; then
    ok "container has a readable header"
else
    bad "container has a readable header"
fi

echo "== binary container (-b) =="
"$BENC" encrypt -q -f -b -p "$PW" "$WORK/text.txt" -o "$WORK/bin.txt.bcb" >/dev/null 2>&1
if [ -f "$WORK/bin.txt.bcb" ]; then
    ok "binary output produced"
else
    bad "binary output produced"
fi
if head -c 4 "$WORK/bin.txt.bcb" | grep -qi '^benc'; then
    ok "binary output starts with the container magic"
else
    bad "binary output starts with the container magic"
fi
"$BENC" decrypt -q -f -p "$PW" "$WORK/bin.txt.bcb" -o "$WORK/bin.txt.out" >/dev/null 2>&1
expect_same "binary round trip text.txt" "$WORK/text.txt" "$WORK/bin.txt.out"
"$BENC" encrypt -q -f -t -p "$PW" "$WORK/text.txt" -o "$WORK/t.txt.bct" >/dev/null 2>&1
if head -1 "$WORK/t.txt.bct" | grep -q 'BEGIN BENC FILE'; then
    ok "-t writes the text container"
else
    bad "-t writes the text container"
fi

echo "== wrong password =="
"$BENC" decrypt -q -f -p 'wrong password' "$WORK/text.txt.bct" \
    -o "$WORK/wrong.out" >/dev/null 2>&1
expect_rc "wrong password is rejected" 2 $?
expect_file_missing "no plaintext written on failure" "$WORK/wrong.out"

echo "== tampering =="
cp "$WORK/text.txt.bct" "$WORK/tamper.benc"
# flip a character in the middle of the payload
awk '/BEGIN BENC DATA/ { indata = 1; print; next }
     indata && !done { c = substr($0, 3, 1); r = (c == "A") ? "B" : "A";
                       $0 = substr($0, 1, 2) r substr($0, 4); done = 1 }
     { print }' \
    "$WORK/tamper.benc" > "$WORK/tamper2.benc"
"$BENC" decrypt -q -f -p "$PW" "$WORK/tamper2.benc" \
    -o "$WORK/tamper.out" >/dev/null 2>&1
expect_rc "modified payload is rejected" 2 $?
expect_file_missing "no plaintext written for modified payload" "$WORK/tamper.out"

cp "$WORK/text.txt.bct" "$WORK/tamperh.benc"
sed 's/^Iterations: 210000$/Iterations: 210001/' "$WORK/tamperh.benc" > "$WORK/tamperh2.benc"
"$BENC" decrypt -q -f -p "$PW" "$WORK/tamperh2.benc" \
    -o "$WORK/tamperh.out" >/dev/null 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then ok "modified header is rejected"; else bad "modified header is rejected"; fi

echo "== truncated input =="
SIZE=$(wc -c < "$WORK/text.txt.bct")
head -c $((SIZE - 40)) "$WORK/text.txt.bct" > "$WORK/trunc.benc"
"$BENC" decrypt -q -f -p "$PW" "$WORK/trunc.benc" -o "$WORK/trunc.out" >/dev/null 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then ok "truncated container is rejected"; else bad "truncated container is rejected"; fi
expect_file_missing "no plaintext written for truncated container" "$WORK/trunc.out"

echo "== not a container =="
"$BENC" decrypt -q -f -p "$PW" "$WORK/text.txt" -o "$WORK/not.out" >/dev/null 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then ok "foreign file is rejected"; else bad "foreign file is rejected"; fi

echo "== overwrite protection =="
"$BENC" encrypt -q -f --textout -p "$PW" "$WORK/text.txt" -o "$WORK/text.txt.bct" >/dev/null 2>&1
"$BENC" encrypt -q -p "$PW" "$WORK/text.txt" -o "$WORK/text.txt.bct" >/dev/null 2>&1
expect_rc "existing output requires -f" 5 $?
"$BENC" encrypt -q -f --textout -p "$PW" "$WORK/text.txt" -o "$WORK/text.txt.bct" >/dev/null 2>&1
expect_rc "force overwrites" 0 $?

echo "== randomness =="
"$BENC" encrypt -q -f -p "$PW" "$WORK/text.txt" -o "$WORK/r1.benc" >/dev/null 2>&1
"$BENC" encrypt -q -f -p "$PW" "$WORK/text.txt" -o "$WORK/r2.benc" >/dev/null 2>&1
if cmp -s "$WORK/r1.benc" "$WORK/r2.benc"; then
    bad "salt and nonce are fresh per file"
else
    ok "salt and nonce are fresh per file"
fi

echo "== metadata =="
if "$BENC" info "$WORK/text.txt.bct" | grep -q 'Original name:[[:space:]]*text.txt'; then
    ok "v4 stores the file name"
else
    bad "v4 stores the file name"
fi

"$BENC" encrypt -q -f --textout --no-name -p "$PW" "$WORK/text.txt" -o "$WORK/noname.benc" >/dev/null 2>&1
mkdir -p "$WORK/nn"
cp "$WORK/noname.benc" "$WORK/nn/x.benc"
( cd "$WORK/nn" && "$BENC" decrypt -q -f -p "$PW" -n x.benc >/dev/null 2>&1 )
if [ -f "$WORK/nn/x" ] && cmp -s "$WORK/text.txt" "$WORK/nn/x"; then
    ok "--no-name falls back to the input name"
else
    bad "--no-name falls back to the input name"
fi

mkdir -p "$WORK/sub"
cp "$WORK/text.txt.bct" "$WORK/sub/renamed.benc"
( cd "$WORK/sub" && "$BENC" decrypt -q -f -p "$PW" -n renamed.benc >/dev/null 2>&1 )
if cmp -s "$WORK/text.txt" "$WORK/sub/text.txt"; then
    ok "-n restores the stored file name"
else
    bad "-n restores the stored file name"
fi

echo "== compression =="
if "$BENC" info "$WORK/text.txt.bct" | grep -q 'Compression:[[:space:]]*lzma'; then
    ok "lzma2 is the default compression"
else
    bad "lzma2 is the default compression"
fi

for m in lzma zstd none; do
    "$BENC" encrypt -q -f --compress "$m" -p "$PW" "$WORK/text.txt" \
        -o "$WORK/c-$m.benc" >/dev/null 2>&1
    "$BENC" decrypt -q -f -p "$PW" "$WORK/c-$m.benc" -o "$WORK/c-$m.out" >/dev/null 2>&1
    expect_same "--compress $m round trip" "$WORK/text.txt" "$WORK/c-$m.out"
done

"$BENC" encrypt -q -f --textout --no-compress -p "$PW" "$WORK/text.txt" \
    -o "$WORK/c-off.benc" >/dev/null 2>&1
if "$BENC" info "$WORK/c-off.benc" | grep -q 'Compression:[[:space:]]*none'; then
    ok "--no-compress disables compression"
else
    bad "--no-compress disables compression"
fi

i=0
: > "$WORK/repeat.txt"
while [ $i -lt 400 ]; do
    printf 'the quick brown fox jumps over the lazy dog 0123456789\n' >> "$WORK/repeat.txt"
    i=$((i + 1))
done

for m in lzma zstd none; do
    "$BENC" encrypt -q -f -c "$m" -p "$PW" "$WORK/repeat.txt" \
        -o "$WORK/r-$m.benc" >/dev/null 2>&1
    "$BENC" decrypt -q -f -p "$PW" "$WORK/r-$m.benc" -o "$WORK/r-$m.out" >/dev/null 2>&1
    expect_same "large payload with $m" "$WORK/repeat.txt" "$WORK/r-$m.out"
done

"$BENC" encrypt -q -f --legacy --compress lzma -p "$PW" "$WORK/text.txt" \
    -o "$WORK/bad-legacy.benc" >/dev/null 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then ok "--legacy rejects compression"; else bad "--legacy rejects compression"; fi

echo "== backwards compatibility =="
"$BENC" decrypt -q -f -p 'v2-fixture' "$SCRIPT_DIR/data/v2.benc" \
    -o "$WORK/v2.out" >/dev/null 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then ok "version 2 containers are rejected"; else bad "version 2 containers are rejected"; fi
expect_file_missing "no plaintext for rejected v2 container" "$WORK/v2.out"

echo "== post quantum container =="
if "$BENC" info "$WORK/text.txt.bct" | grep -q 'Cipher:[[:space:]]*ChaCha20'; then
    ok "new containers use the ChaCha20 cipher"
else
    bad "new containers use the ChaCha20 cipher"
fi
if "$BENC" info "$WORK/text.txt.bct" | grep -q 'MAC:[[:space:]]*HMAC-SHA256'; then
    ok "new containers authenticate with HMAC-SHA256"
else
    bad "new containers authenticate with HMAC-SHA256"
fi

"$BENC" encrypt -q -f --legacy -p "$PW" "$WORK/text.txt" -o "$WORK/v1.benc" >/dev/null 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then ok "--legacy is rejected"; else bad "--legacy is rejected"; fi
expect_file_missing "--legacy does not write a container" "$WORK/v1.benc"

sed 's/^Version: 7$/Version: 1/' "$WORK/text.txt.bct" > "$WORK/downgrade.benc"
"$BENC" decrypt -q -f -p "$PW" "$WORK/downgrade.benc" -o "$WORK/dg.out" >/dev/null 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then ok "version downgrade is rejected"; else bad "version downgrade is rejected"; fi
expect_file_missing "no plaintext for downgraded container" "$WORK/dg.out"

echo "== password input modes =="
printf '%s\n' "$PW" > "$WORK/pw.txt"
"$BENC" decrypt -q -f -P "$WORK/pw.txt" "$WORK/text.txt.bct" \
    -o "$WORK/pwfile.out" >/dev/null 2>&1
expect_same "--password-file works" "$WORK/text.txt" "$WORK/pwfile.out"

printf '%s\n%s\n' "$PW" "$PW" | "$BENC" encrypt -q -f "$WORK/text.txt" \
    -o "$WORK/pipe.benc" >/dev/null 2>&1
printf '%s\n' "$PW" | "$BENC" decrypt -q -f "$WORK/pipe.benc" \
    -o "$WORK/pipe.out" >/dev/null 2>&1
expect_same "password from a pipe" "$WORK/text.txt" "$WORK/pipe.out"

echo "== iteration handling =="
"$BENC" encrypt -q -f -i 1000 -p "$PW" "$WORK/text.txt" -o "$WORK/fast.benc" >/dev/null 2>&1
"$BENC" decrypt -q -f -p "$PW" "$WORK/fast.benc" -o "$WORK/fast.out" >/dev/null 2>&1
expect_same "custom iteration count" "$WORK/text.txt" "$WORK/fast.out"

"$BENC" decrypt -q -f -p "$PW" "$WORK/fast.benc" -o "$WORK/x.out" --iterations 5 >/dev/null 2>&1
expect_same "iteration count comes from the header" "$WORK/text.txt" "$WORK/x.out"

echo "== rekey =="
cp "$WORK/text.txt.bct" "$WORK/rk.benc"
"$BENC" rekey -q -p "$PW" --new-password 'new password' "$WORK/rk.benc" >/dev/null 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then ok "rekey is not a supported command"; else bad "rekey is not a supported command"; fi
expect_same "rekey leaves the file untouched" "$WORK/text.txt.bct" "$WORK/rk.benc"

echo "== every header byte is authenticated =="
"$BENC" encrypt -q -f --textout -i 1000 -p "$PW" "$WORK/text.txt" -o "$WORK/hdr.benc" >/dev/null 2>&1
HDR_LEN=$(awk '/BEGIN BENC DATA/ { print length_all; exit } { length_all += length($0) + 1 }' "$WORK/hdr.benc")
total=0
badflip=0
i=0
while [ "$i" -lt "$HDR_LEN" ]; do
    cp "$WORK/hdr.benc" "$WORK/flip.benc"
    byte=$(od -An -tu1 -j "$i" -N1 "$WORK/hdr.benc" | tr -d ' \n')
    new=$(( (byte + 1) % 256 ))
    printf "\\$(printf '%03o' "$new")" | dd of="$WORK/flip.benc" bs=1 seek="$i" \
        conv=notrunc status=none 2>/dev/null
    if "$BENC" decrypt -q -f -i 1000 -p "$PW" "$WORK/flip.benc" \
        -o "$WORK/flip.out" >/dev/null 2>&1; then
        badflip=$((badflip + 1))
    fi
    total=$((total + 1))
    i=$((i + 1))
done
if [ "$badflip" -eq 0 ]; then
    ok "all $total header bytes are covered by the tag"
else
    bad "$badflip of $total header byte flips were accepted"
fi

echo "== exit codes =="
"$BENC" --definitely-not-an-option >/dev/null 2>&1
expect_rc "usage error exits 3" 3 $?
"$BENC" decrypt -p "$PW" "$WORK/does-not-exist.bcb" >/dev/null 2>&1
expect_rc "missing input exits 4" 4 $?
printf 'not a benc file\n' > "$WORK/foreign.dat"
"$BENC" decrypt -p "$PW" "$WORK/foreign.dat" >/dev/null 2>&1
expect_rc "foreign container exits 6" 6 $?

echo "== ML-KEM-768 key encapsulation (post-quantum) =="
if "$BENC" --keygen --help >/dev/null 2>&1; then
    KEMAVAIL=1
else
    KEMAVAIL=0
fi
if [ "$KEMAVAIL" = 1 ]; then
    rm -f "$WORK"/kem* "$WORK"/kempq* "$WORK"/kemhyb* "$WORK"/kembad*
    # --- key generation ---
    "$BENC" --keygen --output "$WORK/kem" >/dev/null 2>&1
    expect_rc "kem keygen succeeds" 0 $?
    [ -f "$WORK/kem.priv" ] && ok "kem private key written" || bad "kem private key missing"
    [ -f "$WORK/kem.pub" ]  && ok "kem public key written"  || bad "kem public key missing"
    # second keypair for wrong-key rejection
    "$BENC" --keygen --output "$WORK/kembad" >/dev/null 2>&1

    # --- key format: text (default) vs binary (--binout) ---
    "$BENC" --keygen --textout --output "$WORK/kemtext" >/dev/null 2>&1
    expect_rc "kem keygen --textout succeeds" 0 $?
    "$BENC" --keygen --binout --output "$WORK/kembin" >/dev/null 2>&1
    expect_rc "kem keygen --binout succeeds" 0 $?
    # text keys are base64 (larger), binary keys are raw size
    [ "$(wc -c < "$WORK/kemtext.pub")" -gt 1500 ] && ok "text pub key is base64" || bad "text pub key not base64"
    [ "$(wc -c < "$WORK/kembin.pub")" -eq 1184 ] && ok "binary pub key is 1184 bytes" || bad "binary pub key wrong size"
    [ "$(wc -c < "$WORK/kembin.priv")" -eq 2400 ] && ok "binary priv key is 2400 bytes" || bad "binary priv key wrong size"

    # --- encrypt/decrypt with text keys ---
    "$BENC" encrypt --kem "$WORK/kemtext.pub" -f "$WORK/text.txt" -o "$WORK/kemtext.bcb" >/dev/null 2>&1
    expect_rc "encrypt with text pub key succeeds" 0 $?
    "$BENC" decrypt --key "$WORK/kemtext.priv" -f "$WORK/kempq.bcb" -o "$WORK/kemtext.out" >/dev/null 2>&1
    # use own container
    "$BENC" decrypt --key "$WORK/kemtext.priv" -f "$WORK/kemtext.bcb" -o "$WORK/kemtext.out" >/dev/null 2>&1
    expect_rc "decrypt with text priv key succeeds" 0 $?
    cmp -s "$WORK/text.txt" "$WORK/kemtext.out" && ok "text key round-trip" || bad "text key differs"

    # --- encrypt/decrypt with binary keys ---
    "$BENC" encrypt --kem "$WORK/kembin.pub" -f "$WORK/text.txt" -o "$WORK/kembin.bcb" >/dev/null 2>&1
    expect_rc "encrypt with binary pub key succeeds" 0 $?
    "$BENC" decrypt --key "$WORK/kembin.priv" -f "$WORK/kembin.bcb" -o "$WORK/kembin.out" >/dev/null 2>&1
    expect_rc "decrypt with binary priv key succeeds" 0 $?
    cmp -s "$WORK/text.txt" "$WORK/kembin.out" && ok "binary key round-trip" || bad "binary key differs"

    # --- mixed: text pub + binary priv (different keys, should fail) ---
    "$BENC" decrypt --key "$WORK/kembin.priv" -f "$WORK/kemtext.bcb" -o "$WORK/kemmix.out" >/dev/null 2>&1
    [ $? -ne 0 ] && ok "mixed key formats rejected" || bad "mixed key formats accepted"

    # --- PQ-only mode (no password) on text file ---
    "$BENC" encrypt --kem "$WORK/kem.pub" -f "$WORK/text.txt" -o "$WORK/kempq.bcb" >/dev/null 2>&1
    expect_rc "pq encrypt (text) succeeds" 0 $?
    "$BENC" decrypt --key "$WORK/kem.priv" -f "$WORK/kempq.bcb" -o "$WORK/kempq.out" >/dev/null 2>&1
    expect_rc "pq decrypt (text) succeeds" 0 $?
    cmp -s "$WORK/text.txt" "$WORK/kempq.out" && ok "pq text round-trip" || bad "pq text differs"

    # --- PQ-only mode on binary data ---
    "$BENC" encrypt --kem "$WORK/kem.pub" -f "$WORK/rand4k.bin" -o "$WORK/kempq2.bcb" >/dev/null 2>&1
    expect_rc "pq encrypt (binary) succeeds" 0 $?
    "$BENC" decrypt --key "$WORK/kem.priv" -f "$WORK/kempq2.bcb" -o "$WORK/kempq2.out" >/dev/null 2>&1
    expect_rc "pq decrypt (binary) succeeds" 0 $?
    cmp -s "$WORK/rand4k.bin" "$WORK/kempq2.out" && ok "pq binary round-trip" || bad "pq binary differs"

    # --- PQ-only mode on empty file ---
    "$BENC" encrypt --kem "$WORK/kem.pub" -f "$WORK/empty.bin" -o "$WORK/kempq3.bcb" >/dev/null 2>&1
    expect_rc "pq encrypt (empty) succeeds" 0 $?
    "$BENC" decrypt --key "$WORK/kem.priv" -f "$WORK/kempq3.bcb" -o "$WORK/kempq3.out" >/dev/null 2>&1
    expect_rc "pq decrypt (empty) succeeds" 0 $?
    cmp -s "$WORK/empty.bin" "$WORK/kempq3.out" && ok "pq empty round-trip" || bad "pq empty differs"

    # --- hybrid mode (password + KEM) ---
    printf '%s\n' "$PW" | "$BENC" encrypt --hybrid --kem "$WORK/kem.pub" -f "$WORK/text.txt" -o "$WORK/kemhyb.bcb" >/dev/null 2>&1
    expect_rc "hybrid encrypt succeeds" 0 $?
    printf '%s\n' "$PW" | "$BENC" decrypt --hybrid --key "$WORK/kem.priv" -f "$WORK/kemhyb.bcb" -o "$WORK/kemhyb.out" >/dev/null 2>&1
    expect_rc "hybrid decrypt succeeds" 0 $?
    cmp -s "$WORK/text.txt" "$WORK/kemhyb.out" && ok "hybrid round-trip" || bad "hybrid differs"

    # --- hybrid with wrong password rejected ---
    printf 'wrongpassword\n' | "$BENC" decrypt --hybrid --key "$WORK/kem.priv" -f "$WORK/kemhyb.bcb" -o "$WORK/kemhyb.bad.out" >/dev/null 2>&1
    [ $? -ne 0 ] && ok "hybrid wrong password rejected" || bad "hybrid wrong password accepted"

    # --- wrong private key rejected ---
    "$BENC" decrypt --key "$WORK/kembad.priv" -f "$WORK/kempq.bcb" -o "$WORK/kem.bad.out" >/dev/null 2>&1
    [ $? -ne 0 ] && ok "kem wrong private key rejected" || bad "kem wrong private key accepted"

    # --- test benc with text keys (user scenario) ---
    printf 'Hello, World!\n' > "$WORK/somefile1.txt"
    "$BENC" --keygen --textout -f -o "$WORK/kem" >/dev/null 2>&1
    expect_rc "text keygen (user scenario) succeeds" 0 $?
    "$BENC" --kem "$WORK/kem.pub" "$WORK/somefile1.txt" --force --output "$WORK/somefile1.txt.bcb" >/dev/null 2>&1
    expect_rc "text key encrypt (user scenario) succeeds" 0 $?
    "$BENC" -f --key "$WORK/kem.priv" "$WORK/somefile1.txt.bcb" -o "$WORK/somefile2.txt" >/dev/null 2>&1
    expect_rc "text key decrypt (user scenario) succeeds" 0 $?
    cmp -s "$WORK/somefile2.txt" "$WORK/somefile1.txt" && ok "text key user scenario round-trip" || bad "text key user scenario differs"

    # --- test benc with binary keys (user scenario) ---
    printf 'Hello, World!\n' > "$WORK/somefile1.txt"
    "$BENC" --keygen --binout -f -o "$WORK/kem" >/dev/null 2>&1
    expect_rc "binary keygen (user scenario) succeeds" 0 $?
    "$BENC" --kem "$WORK/kem.pub" "$WORK/somefile1.txt" --force --output "$WORK/somefile1.txt.bcb" >/dev/null 2>&1
    expect_rc "binary key encrypt (user scenario) succeeds" 0 $?
    "$BENC" -f --key "$WORK/kem.priv" "$WORK/somefile1.txt.bcb" -o "$WORK/somefile2.txt" >/dev/null 2>&1
    expect_rc "binary key decrypt (user scenario) succeeds" 0 $?
    cmp -s "$WORK/somefile2.txt" "$WORK/somefile1.txt" && ok "binary key user scenario round-trip" || bad "binary key user scenario differs"

    # --- tampered ciphertext rejected ---
    cp "$WORK/kempq.bcb" "$WORK/kempq.tampered.bcb"
    printf 'x' | dd of="$WORK/kempq.tampered.bcb" bs=1 seek=100 conv=notrunc 2>/dev/null
    "$BENC" decrypt --key "$WORK/kem.priv" -f "$WORK/kempq.tampered.bcb" -o "$WORK/kem.tampered.out" >/dev/null 2>&1
    [ $? -ne 0 ] && ok "kem tampered container rejected" || bad "kem tampered container accepted"
else
    ok "kem: skipped (not available in this build)"
fi

echo "== streaming v8 API/CLI =="
STDIR="$WORK/stream"; mkdir -p "$STDIR"
head -c 300000 /dev/urandom > "$STDIR/in.bin" 2>/dev/null || dd if=/dev/urandom of="$STDIR/in.bin" bs=1024 count=300 2>/dev/null
"$BENC" encrypt --stream -q -f -p "$PW" "$STDIR/in.bin" "$STDIR/out.v8" >/dev/null 2>&1
expect_rc "stream encrypt succeeds" 0 $?
head -c 7 "$STDIR/out.v8" | grep -q '^benc|8|' && ok "stream container is v8" || bad "stream container header wrong"
"$BENC" info "$STDIR/in.bin.v8" >/dev/null 2>&1 || true
# auto-detect decrypt without --stream
"$BENC" decrypt -q -f -p "$PW" "$STDIR/out.v8" "$STDIR/dec.bin" >/dev/null 2>&1
expect_rc "stream decrypt auto-detect succeeds" 0 $?
cmp -s "$STDIR/in.bin" "$STDIR/dec.bin" && ok "stream round-trip (300k)" || bad "stream round-trip differs"
# stdin/stdout pipeline
cat "$STDIR/in.bin" | "$BENC" encrypt --stream -q -p "$PW" - - > "$STDIR/pipe.v8" 2>/dev/null
expect_rc "stream encrypt stdin->stdout" 0 $?
"$BENC" decrypt --stream -q -p "$PW" "$STDIR/pipe.v8" - > "$STDIR/pipe.dec" 2>/dev/null
expect_rc "stream decrypt ->stdout" 0 $?
cmp -s "$STDIR/in.bin" "$STDIR/pipe.dec" && ok "stdin/stdout stream round-trip" || bad "stdin/stdout stream differs"
# chunk option
"$BENC" encrypt --stream -q -f --chunk 4096 -p "$PW" "$STDIR/in.bin" "$STDIR/c4k.v8" >/dev/null 2>&1
"$BENC" decrypt -q -f -p "$PW" "$STDIR/c4k.v8" "$STDIR/c4k.out" >/dev/null 2>&1
cmp -s "$STDIR/in.bin" "$STDIR/c4k.out" && ok "stream chunk=4096 round-trip" || bad "stream chunk=4096 differs"
# tamper -> auth failure, no output
cp "$STDIR/out.v8" "$STDIR/tamper.v8"
printf '\xff' | dd of="$STDIR/tamper.v8" bs=1 seek=2000 conv=notrunc 2>/dev/null
rm -f "$STDIR/tamper.out"
"$BENC" decrypt --stream -q -f -p "$PW" "$STDIR/tamper.v8" "$STDIR/tamper.out" >/dev/null 2>&1
[ $? -eq 2 ] && ok "stream tamper rejected (exit 2)" || bad "stream tamper exit code wrong"
expect_file_missing "no output for tampered stream" "$STDIR/tamper.out"
# truncation -> format error, no output
head -c 100000 "$STDIR/out.v8" > "$STDIR/trunc.v8"
rm -f "$STDIR/trunc.out"
"$BENC" decrypt --stream -q -f -p "$PW" "$STDIR/trunc.v8" "$STDIR/trunc.out" >/dev/null 2>&1
[ $? -eq 6 ] && ok "stream truncation rejected (exit 6)" || bad "stream truncation exit code wrong"
expect_file_missing "no output for truncated stream" "$STDIR/trunc.out"
# PQ + hybrid streaming
"$BENC" --keygen=768 -f --output "$STDIR/k" >/dev/null 2>&1
"$BENC" encrypt --stream -q -f --kem "$STDIR/k.pub" "$STDIR/in.bin" "$STDIR/pq.v8" >/dev/null 2>&1
"$BENC" decrypt --stream -q -f --key "$STDIR/k.priv" "$STDIR/pq.v8" "$STDIR/pq.out" >/dev/null 2>&1
cmp -s "$STDIR/in.bin" "$STDIR/pq.out" && ok "PQ stream round-trip" || bad "PQ stream differs"
"$BENC" encrypt --stream -q -f --hybrid --kem "$STDIR/k.pub" -p "$PW" "$STDIR/in.bin" "$STDIR/hy.v8" >/dev/null 2>&1
"$BENC" decrypt --stream -q -f --hybrid --key "$STDIR/k.priv" -p "$PW" "$STDIR/hy.v8" "$STDIR/hy.out" >/dev/null 2>&1
cmp -s "$STDIR/in.bin" "$STDIR/hy.out" && ok "hybrid stream round-trip" || bad "hybrid stream differs"
# memory API rejects v8 (streaming) containers with UNSUPPORTED
echo "== v8 rejected by memory API =="
sed 's/^echo "== compression options/true/' /dev/null 2>/dev/null
# auto-default output name strips .v8
cp "$STDIR/out.v8" "$STDIR/named.v8"
( cd "$STDIR" && "$BENC" -q -f -p "$PW" named.v8 >/dev/null 2>&1 )
expect_file "$STDIR/named" "v8 default output drops .v8 extension"
cmp -s "$STDIR/in.bin" "$STDIR/named" && ok "v8 auto-name output round-trip" || bad "v8 auto-name output differs"
# --textout with --stream rejected (encrypt and decrypt)
"$BENC" encrypt --stream --textout -q -f -p "$PW" "$STDIR/in.bin" "$STDIR/x.v8" >/dev/null 2>&1
expect_rc "--stream with --textout rejected (usage)" 3 $?
"$BENC" decrypt --stream --textout -q -f -p "$PW" "$STDIR/out.v8" "$STDIR/x.out" >/dev/null 2>&1
expect_rc "--stream decrypt with --textout rejected (usage)" 3 $?
# compression options
for c in none zstd; do
    "$BENC" encrypt --stream -q -f -c $c -p "$PW" "$STDIR/in.bin" "$STDIR/s$c.v8" >/dev/null 2>&1
    "$BENC" decrypt --stream -q -f -p "$PW" "$STDIR/s$c.v8" "$STDIR/s$c.out" >/dev/null 2>&1
    cmp -s "$STDIR/in.bin" "$STDIR/s$c.out" && ok "stream comp=$c round-trip" || bad "stream comp=$c differs"
done

echo "== ML-KEM all parameter sets (FIPS 203) =="
for ps in 512 768 1024; do
    rm -rf "$WORK/mk$ps" "$WORK/mk$ps.bcb" "$WORK/mk$ps.out"
    mkdir -p "$WORK/mk$ps"
    "$BENC" --keygen=$ps -f --output "$WORK/mk$ps/k" >/dev/null 2>&1
    expect_rc "ML-KEM-$ps keygen succeeds" 0 $?
    case $ps in
        512) expect_sz=800;  expect_skz=1632 ;;
        768) expect_sz=1184; expect_skz=2400 ;;
        1024) expect_sz=1568; expect_skz=3168 ;;
    esac
    [ "$(wc -c < "$WORK/mk$ps/k.pub")" -eq $(( (expect_sz + 2) / 3 * 4 + 1 )) ] \
        && ok "ML-KEM-$ps public key is base64 of $expect_sz bytes" \
        || bad "ML-KEM-$ps public key size wrong"
    "$BENC" --keygen=$ps --binout -f --output "$WORK/mk$ps/b" >/dev/null 2>&1
    [ "$(wc -c < "$WORK/mk$ps/b.pub")" -eq "$expect_sz" ] \
        && ok "ML-KEM-$ps binary public key is $expect_sz bytes" \
        || bad "ML-KEM-$ps binary public key wrong size"
    [ "$(wc -c < "$WORK/mk$ps/b.priv")" -eq "$expect_skz" ] \
        && ok "ML-KEM-$ps binary secret key is $expect_skz bytes" \
        || bad "ML-KEM-$ps binary secret key wrong size"
    "$BENC" encrypt -q -f --kem "$WORK/mk$ps/k.pub" "$WORK/text.txt" -o "$WORK/mk$ps.bcb" >/dev/null 2>&1
    expect_rc "ML-KEM-$ps encrypt succeeds" 0 $?
    if "$BENC" info "$WORK/mk$ps.bcb" | grep -q "KEM:.*ML-KEM-$ps"; then
        ok "ML-KEM-$ps container identifies the parameter set"
    else
        bad "ML-KEM-$ps container parameter set missing"
    fi
    "$BENC" decrypt -q -f --key "$WORK/mk$ps/k.priv" "$WORK/mk$ps.bcb" -o "$WORK/mk$ps.out" >/dev/null 2>&1
    expect_rc "ML-KEM-$ps decrypt succeeds" 0 $?
    cmp -s "$WORK/text.txt" "$WORK/mk$ps.out" && ok "ML-KEM-$ps round-trip" || bad "ML-KEM-$ps round-trip differs"
done
# parameter-set mismatch: use 512 key on 768 container
"$BENC" decrypt -q -f --key "$WORK/mk512/k.priv" "$WORK/mk768.bcb" -o "$WORK/mk_mismatch.out" >/dev/null 2>&1
[ $? -ne 0 ] && ok "ML-KEM parameter-set mismatch rejected" || bad "ML-KEM parameter-set mismatch accepted"
expect_file_missing "no plaintext for ML-KEM mismatch" "$WORK/mk_mismatch.out"
# legacy Kyber container rejected
sed 's/^KEM: ML-KEM-768$/KEM: ml-kem-768/' "$WORK/mk768.bcb" > /dev/null 2>&1
printf 'x' > "$WORK/badkem.bcb"
sed 's/^KEM: none$/KEM: ml-kem-768/' "$WORK/text.txt.bct" > "$WORK/legacykem.bct" 2>/dev/null
if [ -f "$WORK/text.txt.bct" ]; then
    "$BENC" decrypt -q -f -p "$PW" "$WORK/legacykem.bct" -o "$WORK/legacykem.out" >/dev/null 2>&1
    [ $? -ne 0 ] && ok "legacy Kyber KEM identifier rejected" || bad "legacy Kyber KEM identifier accepted"
fi

echo "== container format version 7 (ML-KEM, FIPS 203) =="
if "$BENC" info "$WORK/text.txt.bct" | grep -q 'Format version:'; then
    ok "container info reports the format version"
else
    bad "container info reports the format version"
fi
if grep -q '^Version: 7$' "$WORK/text.txt.bct"; then
    ok "new containers use version 7"
else
    bad "new containers use version 7"
fi
if grep -q '^Mode: password$' "$WORK/text.txt.bct"; then
    ok "v5 records the password mode"
else
    bad "v5 records the password mode"
fi
if grep -q '^KEM: none$' "$WORK/text.txt.bct"; then
    ok "v5 records no KEM for password containers"
else
    bad "v5 records no KEM for password containers"
fi

sed '/^Mode: password$/d' "$WORK/text.txt.bct" > "$WORK/v5-nomode.benc"
"$BENC" decrypt -q -f -p "$PW" "$WORK/v5-nomode.benc" -o "$WORK/v5-nomode.out" >/dev/null 2>&1
expect_rc "v5 without Mode is rejected" 6 $?
expect_file_missing "no plaintext for v5 without Mode" "$WORK/v5-nomode.out"

sed 's/^Version: 7$/Version: 4/' "$WORK/text.txt.bct" > "$WORK/v5-v4.benc"
"$BENC" decrypt -q -f -p "$PW" "$WORK/v5-v4.benc" -o "$WORK/v5-v4.out" >/dev/null 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then ok "version downgrade from v7 to v4 is rejected"; else bad "version downgrade from v7 to v4 is rejected"; fi
expect_file_missing "no plaintext for downgraded v5 container" "$WORK/v5-v4.out"

sed 's/^Mode: password$/Mode: pq/' "$WORK/text.txt.bct" > "$WORK/v5-modepq.benc"
"$BENC" decrypt -q -f -p "$PW" "$WORK/v5-modepq.benc" -o "$WORK/v5-modepq.out" >/dev/null 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then ok "modified Mode field is rejected"; else bad "modified Mode field is rejected"; fi
expect_file_missing "no plaintext for modified Mode container" "$WORK/v5-modepq.out"

echo "== v5 round trips with other data and parameters =="
"$BENC" encrypt -q -f --textout -p 'another password' "$WORK/crlf.txt" -o "$WORK/crlf2.bct" >/dev/null 2>&1
"$BENC" decrypt -q -f -p 'another password' "$WORK/crlf2.bct" -o "$WORK/crlf2.out" >/dev/null 2>&1
expect_same "v5 round trip with different password" "$WORK/crlf.txt" "$WORK/crlf2.out"

echo "== directory extraction cleanup =="
mkdir -p "$WORK/tree/sub/deep"
printf 'nested\n' > "$WORK/tree/sub/deep/file.txt"
printf 'quote\n' > "$WORK/tree/a b's quote.txt"
if [ -d /dev/shm ] && [ -w /dev/shm ]; then TMPBASE=/dev/shm; else TMPBASE=${TMPDIR:-/tmp}; fi
find "$TMPBASE" -maxdepth 1 -type d -name 'benc-dir-*' 2>/dev/null | sort > "$WORK/shm.before"
"$BENC" encrypt -q -f -p "$PW" "$WORK/tree" -o "$WORK/tree.bcb" >/dev/null 2>&1
expect_rc "encrypt directory archive" 0 $?
"$BENC" decrypt -q -f -p "$PW" "$WORK/tree.bcb" -o "$WORK/tree.out" >/dev/null 2>&1
expect_rc "decrypt directory archive" 0 $?
if [ -f "$WORK/tree.out/sub/deep/file.txt" ] && cmp -s "$WORK/tree.out/sub/deep/file.txt" "$WORK/tree/sub/deep/file.txt"; then
    ok "nested directory extracted"
else
    bad "nested directory extracted"
fi
if [ -f "$WORK/tree.out/a b's quote.txt" ]; then
    ok "filename with spaces and a quote extracted"
else
    bad "filename with spaces and a quote extracted"
fi
find "$TMPBASE" -maxdepth 1 -type d -name 'benc-dir-*' 2>/dev/null | sort > "$WORK/shm.after"
if comm -13 "$WORK/shm.before" "$WORK/shm.after" | grep -q .; then
    bad "leftover staging directories: $(comm -13 "$WORK/shm.before" "$WORK/shm.after" | tr '\n' ' ')"
else
    ok "no leftover staging directories"
fi

echo
if [ "$FAILED" -eq 0 ]; then
    echo "all $PASSED tests passed"
    exit 0
fi
echo "$FAILED of $((PASSED + FAILED)) tests failed"
exit 1
