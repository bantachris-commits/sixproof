#!/bin/sh
# Reproducible build of the ML-KEM-1024 WebAssembly module used by Sixproof.
#
#   Source:    https://github.com/pq-code-package/mlkem-native  tag v2.0.0
#   Commit:    d1b2fe782888bdb761a50336012923180be7f502
#   Toolchain: clang 18.1.3 + wasm-ld 18.1.3 (Ubuntu 24.04: apt install clang-18 lld-18)
#
# Usage:  wasm/build.sh            build and compare with the committed hash
#         wasm/build.sh --update   build and overwrite the committed module + hash
set -eu
cd "$(dirname "$0")"

COMMIT=d1b2fe782888bdb761a50336012923180be7f502
SRC=${MLKEM_SRC:-.mlkem-native}
CLANG=$(command -v clang-18 || command -v clang)
WASMLD=$(command -v wasm-ld-18 || command -v wasm-ld)

if [ ! -d "$SRC" ]; then
  git -c advice.detachedHead=false clone --quiet --depth 1 --branch v2.0.0 https://github.com/pq-code-package/mlkem-native "$SRC"
fi
test "$(git -C "$SRC" rev-parse HEAD)" = "$COMMIT" || { echo "mlkem-native checkout is not $COMMIT" >&2; exit 1; }
VER=$("$CLANG" --version | head -1)
echo "$VER"
case "$VER" in *"clang version 18.1.3"*) ;; *) echo "need clang 18.1.3 for a byte-identical build (Ubuntu 24.04: apt install clang-18 lld-18)" >&2; exit 1;; esac

OUT=$(mktemp -d)
DEFS="-DMLK_CONFIG_PARAMETER_SET=1024 -DMLK_CONFIG_NO_RANDOMIZED_API -DMLK_CONFIG_NAMESPACE_PREFIX=spmlkem"
FLAGS="--target=wasm32 -O2 -ffreestanding -nostdlib -fno-builtin -fno-ident -ffile-prefix-map=$(cd "$SRC" && pwd)=. -ffile-prefix-map=$(pwd)=. -Iinclude -I$SRC/mlkem"
"$CLANG" $FLAGS $DEFS -c "$SRC/mlkem/mlkem_native.c" -o "$OUT/mlkem.o"
"$CLANG" $FLAGS $DEFS -c glue.c -o "$OUT/glue.o"
"$WASMLD" --no-entry --strip-all --initial-memory=524288 --max-memory=524288 -z stack-size=262144 \
  --export=sp_pk --export=sp_sk --export=sp_ct --export=sp_ss --export=sp_coins \
  --export=sp_keypair --export=sp_enc --export=sp_dec --export=sp_wipe \
  "$OUT/mlkem.o" "$OUT/glue.o" -o "$OUT/mlkem1024.wasm"

BUILT=$(sha256sum "$OUT/mlkem1024.wasm" | cut -d' ' -f1)
echo "built:     $BUILT"
if [ "${1:-}" = "--update" ]; then
  cp "$OUT/mlkem1024.wasm" mlkem1024.wasm
  echo "$BUILT  mlkem1024.wasm" > mlkem1024.wasm.sha256
  echo "updated committed module"
else
  WANT=$(cut -d' ' -f1 mlkem1024.wasm.sha256)
  echo "committed: $WANT"
  test "$BUILT" = "$WANT" || { echo "MISMATCH: rebuilt module differs from the committed one" >&2; exit 1; }
  cmp -s "$OUT/mlkem1024.wasm" mlkem1024.wasm || { echo "MISMATCH: committed mlkem1024.wasm differs from its hash file" >&2; exit 1; }
  echo "reproducible: OK"
fi
rm -rf "$OUT"
