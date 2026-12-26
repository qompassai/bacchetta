#!/usr/bin/env bash
# Cross-build bacchetta for aarch64-unknown-linux-gnu, and (with
# --probe) run the results under qemu-aarch64. The route of record
# is docs/cross-building.md; this script is that page in code.
#
# Toolchain homes (primo):
#   $BACCHETTA_ARM_TC        Arm GNU Toolchain 14.2.Rel1
#                            (default ~/.local/share/toolchains/arm-gnu-14.2.rel1)
#   $BACCHETTA_AARCH64_SYSROOT
#                            Debian trixie arm64 fontconfig sysroot
#                            (default ~/.local/share/toolchains/aarch64-sysroot)
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
export RUSTC_WRAPPER=
TC="${BACCHETTA_ARM_TC:-$HOME/.local/share/toolchains/arm-gnu-14.2.rel1}"
SR="${BACCHETTA_AARCH64_SYSROOT:-$HOME/.local/share/toolchains/aarch64-sysroot}"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$TC/bin/aarch64-none-linux-gnu-gcc"
export CC_aarch64_unknown_linux_gnu="$TC/bin/aarch64-none-linux-gnu-gcc"
export CXX_aarch64_unknown_linux_gnu="$TC/bin/aarch64-none-linux-gnu-g++"
export AR_aarch64_unknown_linux_gnu="$TC/bin/aarch64-none-linux-gnu-ar"
# fontconfig is the one target library the GUI's font stack links;
# the sysroot carries it (and its closure) for the target.
export PKG_CONFIG_ALLOW_CROSS=1
export PKG_CONFIG_SYSROOT_DIR="$SR"
export PKG_CONFIG_PATH="$SR/usr/lib/aarch64-linux-gnu/pkgconfig"
# ld resolves the sysroot libraries' own DT_NEEDED closure only
# with an rpath-link into the sysroot lib dir.
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C link-arg=-Wl,-rpath-link,$SR/usr/lib/aarch64-linux-gnu"

cd "$(dirname "$0")/.."
cargo build --workspace --target aarch64-unknown-linux-gnu

if [ "${1:-}" = "--probe" ]; then
    BIN=target/aarch64-unknown-linux-gnu/debug
    qemu-aarch64 -L "$TC/aarch64-none-linux-gnu/libc" \
        "$BIN/bacchetta-tui" capture-text /tmp/bacchetta-aarch64-capture.txt
    echo "tui capture: /tmp/bacchetta-aarch64-capture.txt"
    printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}' \
        | timeout 15 qemu-aarch64 -L "$TC/aarch64-none-linux-gnu/libc" "$BIN/bacchetta"
fi
