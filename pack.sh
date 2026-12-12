#!/usr/bin/env bash
#
# Pack a built core .so into the stage-3 C ABI loader.
#
#   OUT=librt-core-x86.so ./build.sh
#   CORE=librt-core-x86.so OUT=librt-x86.so ./pack.sh
#
# The result exports exactly five symbols (jpeg_CreateDecompress, jpeg_destroy_decompress, jpeg_mem_src, jpeg_read_header,
# jpeg_std_error). On first call it probes the environment, decrypts and decompresses
# the core into a sealed memfd, dlopen()s it from there, and drops the tokens
# from the environment block.
#
# Nothing about the payload layout is stable between builds: the master key,
# salt, nonces, segment boundaries, segment order, junk tails and the mask
# tables are all regenerated here, and every parameter is compiled into the
# loader as masked bytes.
#
# Pipeline:
#   1. zstd -22 --long=21        compress the core (2 MiB decoder window)
#   2. ChaCha20-Poly1305         encrypt (middle layer)
#   3. AES-256-GCM               encrypt again through mbedtls (outer layer)
#   4. four shuffled segments    no magic bytes, no length field on disk
#   5. verify_pack               decode it back independently, compare sha256
#   6. postprocess + audit       strip, pad, marker-free gate
#
set -euo pipefail

cd "$(dirname "$0")"

ARCH="${ARCH:-$(uname -m)}"
case "$ARCH" in
x86_64 | amd64) ARCH=x86 ;;
aarch64 | arm64) ARCH=arm ;;
esac

CORE="${CORE:-librt-core-${ARCH}.so}"
OUT="${OUT:-librt-${ARCH}.so}"
WORK="${WORK:-build/pack-${ARCH}}"

[ -f "$CORE" ] || {
	echo "FATAL: core library not found: $CORE" >&2
	exit 1
}

for tool in cc ld python3 stat; do
	command -v "$tool" >/dev/null 2>&1 || {
		echo "FATAL: $tool not found" >&2
		exit 1
	}
done

ZSTD_BIN="${ZSTD_BIN:-$(command -v zstd || true)}"
[ -n "$ZSTD_BIN" ] || {
	echo "FATAL: zstd not found (apt-get install -y zstd)" >&2
	exit 1
}

mkdir -p "$WORK/payload"

MB_CFLAGS="-O2 -Ithird_party/mbedtls/include -Ithird_party/mbedtls/library"

echo "== mbedtls (AES-GCM only)"
bash tools/build_mbedtls.sh "$WORK/libmbedtls-lrt.a"

echo "== gcm3 (AES-256-GCM helper)"
# shellcheck disable=SC2086
cc $MB_CFLAGS -o "$WORK/gcm3" tools/gcm3.c "$WORK/libmbedtls-lrt.a"

echo "== payload (zstd -> chacha20-poly1305 -> aes-256-gcm -> 4 segments)"
python3 tools/pack3.py --core "$CORE" --outdir "$WORK/payload" \
	--gcm3 "$WORK/gcm3" --zstd "$ZSTD_BIN"

echo "== segment objects"
WORK_ABS="$(cd "$WORK" && pwd)"
(
	cd "$WORK/payload"
	for k in 0 1 2 3; do
		ld -r -b binary -o "$WORK_ABS/s$k.o" "s$k.bin"
	done
)

echo "== link loader"
RAW_SIZE="$(stat -c%s "$CORE")"
# Instruction-set floor, same as build.sh gives the core: the loader is the
# first native code that runs, and a CI runner's gcc must not be free to
# vectorise a memset into AVX that a cheap VPS then SIGILLs on. x86 only --
# the aarch64 compiler rejects these flags outright.
LOADER_ARCH_CFLAGS=""
if [ "$ARCH" = "x86" ]; then
	LOADER_ARCH_CFLAGS="-march=x86-64 -mno-avx -mno-avx2"
fi
# shellcheck disable=SC2086
cc -O2 $LOADER_ARCH_CFLAGS -fPIC -shared -s \
	-fvisibility=hidden \
	-fno-asynchronous-unwind-tables -fno-unwind-tables \
	-fstack-protector-strong -D_FORTIFY_SOURCE=2 \
	-DLOADER_RAW_SIZE="$RAW_SIZE" \
	-I"$WORK/payload" \
	-Itools \
	-Ithird_party/mbedtls/include \
	-Ithird_party/mbedtls/library \
	-Wl,-z,relro,-z,now,-z,noexecstack \
	-Wl,--exclude-libs,ALL \
	-Wl,--build-id=none \
	-Wl,--hash-style=gnu \
	-Wl,-soname,libjpeg-turbo.so.8 \
	-Wl,--version-script=tools/exports.map \
	-o "$OUT" \
	tools/loader.c tools/rtc.c tools/guard.c tools/secure_arena.c \
	tools/decoy.c tools/guard_logic.c tools/zeroize.c \
	tools/zstd_trace_stub.c \
	"$WORK/s0.o" "$WORK/s1.o" "$WORK/s2.o" "$WORK/s3.o" \
	"$WORK/libmbedtls-lrt.a" \
	-Wl,-Bstatic -lzstd -Wl,-Bdynamic -ldl -pthread

# The host binds these by name. A symbol the version script hides is a symbol the
# host silently does nothing with -- retire failed that way once, and the
# symptom was "the file is never replaced" with no error anywhere.
for sym in jpeg_CreateDecompress jpeg_destroy_decompress jpeg_mem_src \
	jpeg_std_error jpeg_read_header; do
	if ! nm -D --defined-only "$OUT" 2>/dev/null | grep -qw "$sym"; then
		echo "FATAL: $sym is not exported from $OUT" >&2
		exit 1
	fi
done

# glibc baseline gate. The loader is dlopen'd by whatever Python/Node the
# panel ships; if it references a GLIBC symbol version newer than that
# host's libc, dlopen fails and the failure is deliberately quiet (decoy
# page, no proxy). Building on a newer runner than the target fleet is
# exactly how that happens, so report the highest version the artifact
# actually requires. Warning by default (the build may be intentional);
# STRICT_GLIBC=1 turns it into a failure for release builds.
if command -v readelf >/dev/null 2>&1; then
	max_glibc="$(readelf -V "$OUT" 2>/dev/null | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sort -V | tail -1 || true)"
	if [ -n "$max_glibc" ]; then
		glibc_ver="${max_glibc#GLIBC_}"
		glibc_major="${glibc_ver%%.*}"
		glibc_minor="${glibc_ver#*.}"
		if [ "$glibc_major" -gt 2 ] || { [ "$glibc_major" -eq 2 ] && [ "$glibc_minor" -gt 34 ]; }; then
			echo "WARNING: $OUT requires $max_glibc (> GLIBC_2.34); servers with older glibc will fail to load it" >&2
			if [ "${STRICT_GLIBC:-0}" = "1" ]; then
				echo "FATAL: STRICT_GLIBC=1 and $OUT requires $max_glibc" >&2
				exit 1
			fi
		else
			echo "glibc baseline: $max_glibc (<= GLIBC_2.34)"
		fi
	fi
fi

echo "== verify (independent decode)"
python3 tools/verify_pack.py --dir "$WORK/payload" --core "$CORE" \
	--gcm3 "$WORK/gcm3" --zstd "$ZSTD_BIN"

echo "== postprocess"
python3 tools/postprocess.py "$OUT" --require-tools

echo "== audit"
python3 tools/audit.py "$OUT" --strict

# Per-build secrets: the verifier is done with them.
rm -f "$WORK/payload/verify.json"

echo "packed v3: $CORE ($(stat -c%s "$CORE") bytes) -> $OUT ($(stat -c%s "$OUT") bytes)"
