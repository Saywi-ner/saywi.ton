#!/usr/bin/env bash
# Reproducible libFuzzer+ASAN build for TON parser fuzzing (BoC deserializer target).
# Prereqs: clang-18 with compiler-rt (libclang_rt.fuzzer/asan) + sanitizer headers,
#          system OpenSSL/zlib dev, all third-party/ submodules populated.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
BUILD=build-fuzz

# 1) Configure crypto-only (no QUIC/node), system OpenSSL, sanitizer flags.
cmake -S . -B "$BUILD" -G Ninja \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_BUILD_TYPE=Debug -DUSE_QUIC=OFF \
  -DOPENSSL_CRYPTO_LIBRARY=/usr/lib/x86_64-linux-gnu/libcrypto.so \
  -DOPENSSL_SSL_LIBRARY=/usr/lib/x86_64-linux-gnu/libssl.so \
  -DOPENSSL_INCLUDE_DIR=/usr/include \
  -DCMAKE_C_FLAGS="-fsanitize=address,fuzzer-no-link -g -O1 -fno-omit-frame-pointer" \
  -DCMAKE_CXX_FLAGS="-fsanitize=address,fuzzer-no-link -g -O1 -fno-omit-frame-pointer"

# 2) Build the crypto core static lib (pulls tdutils/tddb_utils/sodium/abseil/crc32c/secp256k1).
ninja -C "$BUILD" ton_crypto_core

# 3) Link the libFuzzer harness against the built static libs.
ABSL=$(find "$BUILD/third-party/abseil-cpp" -name "*.a" | tr '\n' ' ')
clang++ -std=c++20 -fsanitize=address,fuzzer -g -O1 -fno-omit-frame-pointer \
  -I "$BUILD/tdutils" -I crypto -I tdutils -I tddb -I tdactor -I third-party/abseil-cpp -I . \
  fuzz/fuzz_boc.cpp \
  -Wl,--start-group \
  "$BUILD/crypto/libton_crypto_core.a" "$BUILD/tddb/libtddb_utils.a" \
  "$BUILD/tdactor/libtdactor.a" "$BUILD/tdutils/libtdutils.a" \
  "$BUILD/third-party/secp256k1/lib/libsecp256k1.a" "$BUILD/third-party/sodium/lib/libsodium.a" \
  "$BUILD/third-party/crc32c/libcrc32c.a" $ABSL \
  /usr/lib/x86_64-linux-gnu/libcrypto.so /usr/lib/x86_64-linux-gnu/libz.a \
  -Wl,--end-group -lpthread -ldl \
  -o fuzz/fuzz_boc
echo "built: fuzz/fuzz_boc"

# 4) Run:  ASAN_OPTIONS=detect_leaks=0 ./fuzz/fuzz_boc -max_total_time=600 \
#            -rss_limit_mb=4096 -max_len=65536 -artifact_prefix=fuzz/artifacts/ fuzz/corpus
