#!/bin/bash
# Build the libpgpr libFuzzer targets with ASan+UBSan.
# usage: fuzz/build.sh [outdir]   (needs clang with libFuzzer; CC overrides)
set -e
SRC=$(cd "$(dirname "$0")/.." && pwd)
OUT=${1:-$SRC/build-fuzz}
CC=${CC:-$(command -v clang || ls /usr/bin/clang-[0-9]* | sort -V | tail -1)}
CFLAGS="-g -O1 -fno-omit-frame-pointer -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -I$SRC -DPGPR_FUZZ_KEYDIR=\"$SRC/test\""
LIBSRCS="pkt.c item.c alg.c verify.c parse.c armor.c error.c cert.c merge.c util.c"
mkdir -p "$OUT"
for backend in gcrypt openssl; do
  case $backend in
    gcrypt)  BSRC=libgcrypt.c; BLIBS="$(pkg-config --libs libgcrypt)";;
    openssl) BSRC=openssl.c;   BLIBS="$(pkg-config --libs libcrypto)";;
  esac
  for t in pubkey signature armor merge; do
    $CC $CFLAGS -o "$OUT/fuzz_${t}-$backend" "$SRC/fuzz/fuzz_$t.c" \
      $(for s in $LIBSRCS $BSRC; do echo "$SRC/$s"; done) $BLIBS
  done
done
echo "built in $OUT"
