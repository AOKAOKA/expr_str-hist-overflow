#!/system/bin/sh
# Build the minimal test module mini.ko (needs clang + ld.lld)
set -eu
cd "$(dirname "$0")"

CLANG="${CLANG:-clang}"
LD="${LD:-ld.lld}"

# Explicit aarch64 baseline (do not use -march=native: SVE is not enabled in EL0 on many kernels)
ARCH_FLAGS="-target aarch64-linux-gnu -march=armv8.6-a+dotprod+i8mm+bf16"
# KCFI is required; disable PIC/stack-protector/unwind tables to avoid extra sections/symbols
CFLAGS="$ARCH_FLAGS -O2 -ffreestanding -fno-pic -fno-pie -fno-stack-protector \
 -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-addrsig -fsanitize=kcfi"

$CLANG $CFLAGS -c mini.c -o mini.o
$CLANG $ARCH_FLAGS -c versions.S -o versions.o
$CLANG $ARCH_FLAGS -c sections.S -o sections.o
$LD -r -o mini.ko mini.o versions.o sections.o

echo "built: $(pwd)/mini.ko"
ls -l mini.ko
