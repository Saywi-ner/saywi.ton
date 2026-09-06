#!/usr/bin/env bash
# Build the TVM execution fuzzer (fuzz_vm). Reuses the ASan archive and deps
# produced by build_message.sh (fuzz/libtonblockvm_asan.a must exist).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
B=build-fuzz
[ -f fuzz/libtonblockvm_asan.a ] || { echo "run fuzz/build_message.sh first (builds libtonblockvm_asan.a)"; exit 1; }
INC="-I $B/tdutils -I crypto -I tdutils -I tddb -I tdactor -I third-party/abseil-cpp -I crypto/block -I tl/generate -I tl -I ."
ABSL=$(find "$B/third-party/abseil-cpp" -name '*.a' | tr '\n' ' ')
clang++ -std=c++20 -fsanitize=address,fuzzer -g -O1 -fno-omit-frame-pointer $INC \
  fuzz/fuzz_vm_diff.cpp \
  -Wl,--start-group fuzz/libtonblockvm_asan.a \
  "$B/crypto/libton_crypto_core.a" "$B/tddb/libtddb_utils.a" "$B/tdactor/libtdactor.a" "$B/tdutils/libtdutils.a" \
  "$B/third-party/secp256k1/lib/libsecp256k1.a" "$B/third-party/sodium/lib/libsodium.a" \
  third-party/blst/libblst.a "$B/third-party/crc32c/libcrc32c.a" $ABSL \
  /usr/lib/x86_64-linux-gnu/libcrypto.so /usr/lib/x86_64-linux-gnu/libz.a \
  -Wl,--end-group -lpthread -ldl -o fuzz/fuzz_vm_diff
echo "built: fuzz/fuzz_vm_diff"
# Run: ASAN_OPTIONS=detect_leaks=0 ./fuzz/fuzz_vm -max_total_time=600 -rss_limit_mb=4096 \
#        -max_len=8192 -timeout=25 -artifact_prefix=fuzz/artifacts/ fuzz/corpus_vm
