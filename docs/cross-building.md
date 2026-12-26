# Cross-building bacchetta

Bacchetta's surfaces are promised on Linux x86_64, Linux aarch64,
and Windows. The host gate proves x86_64; this page is the route
of record for the other two, as established 2026-12-25 (the
Intune residuals lane). Everything here is free/local: no paid
toolchain, no CI.

## Windows — `x86_64-pc-windows-gnu`

- Toolchain: the repo-pinned nightly already carries the target
  std; the linker is the system mingw (`x86_64-w64-mingw32-gcc`,
  Arch `mingw-w64-gcc`).
- Build: `cargo build --workspace --target x86_64-pc-windows-gnu`
  with `CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc`.
  All three binaries link (`bacchetta.exe`, `bacchetta-tui.exe`,
  `bacchetta-gui.exe`).
- The one source rule this target imposes: no unix-only API
  outside a `#[cfg(unix)]` gate. The mux factory is the standing
  example — on Windows the Apple Mobile Device Service serves
  the usbmux protocol over TCP `127.0.0.1:27015`, so
  `SystemMuxFactory` connects a `TcpStream` there (see
  `src/usb/transport.rs`).

## Linux aarch64 — `aarch64-unknown-linux-gnu`

Two pieces primo did not have, both now installed under
`~/.local/share/toolchains/`:

1. **The cross compiler.** Official Arm GNU Toolchain
   14.2.Rel1 (`arm-gnu-toolchain-14.2.rel1-x86_64-aarch64-none-linux-gnu.tar.xz`
   from developer.arm.com), extracted to
   `~/.local/share/toolchains/arm-gnu-14.2.rel1`. Its
   `aarch64-none-linux-gnu-gcc` (14.2.1) is the linker and the
   C/C++ compiler for the `aarch64-unknown-linux-gnu` target;
   its bundled sysroot supplies the glibc the binaries link and
   the loader the qemu runs below use. (The distro route —
   Arch's `aarch64-linux-gnu-gcc` package — was blocked by a
   stale pacman database lock left over from the 2026-12-25
   disk-full period; the tarball route needs no root and is the
   route of record.)
   The Rust target std for the repo-pinned toolchain is added
   once: `rustup target add --toolchain nightly-2026-10-30 aarch64-unknown-linux-gnu`.
2. **A target fontconfig sysroot**, at
   `~/.local/share/toolchains/aarch64-sysroot`. ring's C build
   was the expected first wall and falls to the Arm compiler
   directly; the real wall is the GUI's font stack: `fontique`
   links fontconfig's direct FFI, so the crate's dlopen mode
   cannot substitute, and `yeslogic-fontconfig-sys` needs a
   target `fontconfig.pc`. The sysroot is assembled from Debian
   trixie arm64 packages (extracted, never installed):
   `libfontconfig1` + `libfontconfig-dev` 2.15.0-2.3,
   `libfreetype6` + `libfreetype-dev` 2.13.3+dfsg-1+deb13u2,
   and the DT_NEEDED closure `libexpat1`, `libpng16-16t64`,
   `libbrotli1`, `libbz2-1.0`, `libuuid1`, `zlib1g`.
   pkg-config reads it via `PKG_CONFIG_SYSROOT_DIR` +
   `PKG_CONFIG_PATH` + `PKG_CONFIG_ALLOW_CROSS=1`, and the link
   needs `-Wl,-rpath-link,<sysroot>/usr/lib/aarch64-linux-gnu`
   so ld follows the sysroot libraries' own dependencies.

`scripts/cross-aarch64.sh` carries the whole environment and
runs the build; `--probe` also runs the results.

## Proof state (2026-12-25)

- `cargo build --workspace --target aarch64-unknown-linux-gnu`
  green; all three binaries are aarch64 ELF.
- Under `qemu-aarch64` (sysroot = the Arm toolchain's libc):
  the TUI's `capture-text` renders its surfaces, and the server
  completes the MCP discover handshake and answers `tools/list`
  with the full 65-tool surface. The GUI binary is built; it is
  not run under qemu — its runtime wants a target fontconfig
  configuration and fonts, which the build sysroot does not
  carry as a runtime root.
