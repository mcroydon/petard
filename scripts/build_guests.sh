#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/target/guests"
mkdir -p "${OUT_DIR}"

OS="$(uname -s)"
CC="${CC:-clang}"

build_one() {
    local src="$1"
    local name
    name="$(basename "${src}" .c)"
    if [[ "${OS}" == "Darwin" ]]; then
        # Native freestanding static ARM64 Mach-O executable with __TEXT at 0x20000 (16 KB aligned, W^X)
        # -mstrict-align prevents unaligned loads/stores while guest Stage-1 MMU is off.
        "${CC}" -O2 -mstrict-align -ffreestanding -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables \
            -nostdlib -e _petard_entry \
            -Wl,-static -Wl,-pagezero_size,0x20000 -Wl,-segaddr,__TEXT,0x20000 \
            -I "${ROOT_DIR}/sdk" \
            "${src}" -o "${OUT_DIR}/${name}.bin"
    else
        # Linux freestanding static ELF64 at 0x20000 with strict 16 KB W^X segment alignment
        "${CC}" -O2 -mno-red-zone -ffreestanding -fno-builtin -fno-stack-protector -fno-pic -fno-pie \
            -fno-asynchronous-unwind-tables -nostdlib -static \
            -Wl,-e,petard_entry -Wl,-Ttext=0x20000 \
            -Wl,-z,common-page-size=0x4000 -Wl,-z,max-page-size=0x4000 \
            -Wl,-z,separate-code -Wl,-z,noexecstack -Wl,--build-id=none \
            -I "${ROOT_DIR}/sdk" \
            "${src}" -o "${OUT_DIR}/${name}.bin"
    fi
    echo "built ${OUT_DIR}/${name}.bin"
}

for f in "${ROOT_DIR}"/guests/native/*.c "${ROOT_DIR}"/guests/hostile/*.c "${ROOT_DIR}"/guests/runtimes/*.c; do
    build_one "${f}"
done
