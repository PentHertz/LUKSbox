# Building luksbox

End-to-end build guide for `luksbox` (CLI) and `luksbox-gui` on every
supported target. Three paths:

| Path | When |
|---|---|
| **Native** (this file, sections per OS) | You're on the OS you want to build for. |
| **Cross-compile from Linux** ([§ Cross-compiling](#cross-compiling-from-linux)) | One Linux box, multiple targets. Uses [`scripts/build_release.sh`](scripts/build_release.sh). |
| **GitHub Actions** ([§ CI release](#ci-release-no-local-toolchain-needed)) | You don't want to install any of the below; let the workflow runners build. |

If you only want to **run** a prebuilt binary, jump to
[Runtime dependencies](#runtime-dependencies-end-users).

---

## Common prerequisites (every platform)

- **Rust 1.88+** (workspace MSRV, pinned in `Cargo.toml`).
  Install via [rustup](https://rustup.rs).
- **Git**, to clone the repo.
- A C toolchain (`cc` / `clang` / MSVC), required by `bindgen` for the
  libfido2 FFI bindings and by some sys crates.

The CLI's default feature set is `["fido2-hardware", "fuse",
"winfsp"]`. `fido2-hardware` links against **libfido2** (Yubico's
reference C library) on Linux and macOS and uses `webauthn.dll` on
Windows. If you don't need YubiKey support, build with
`--no-default-features` and skip every libfido2 dependency in this
guide.

TPM 2.0 keyslots are opt-in on every platform:

- `--features hardware` (FIDO2 + TPM + SEP) links the SYSTEM
  tpm2-tss and needs tpm2-tss >= 4.1.3 installed (Debian 13+,
  Ubuntu 24.10+, Fedora 40+, Arch).
- `--features bundled-tpm` compiles a vendored tpm2-tss during
  `cargo build` instead. Stage the pinned source first: on its own,
  tss-esapi-sys clones its minimum, 4.1.3, which has security advisories
  fixed in 4.2.0 to 4.2.3. The release builds do this:

  ```bash
  export TPM2_TSS_SOURCE_PATH="$(scripts/stage_tpm2_tss.sh /tmp/tpm2-tss-src)"
  ```

  Use it on LTS distros whose system
  tpm2-tss is older (Ubuntu 22.04 ships 3.2, 24.04 ships 4.0.1) and
  on Windows, which has no system tpm2-tss at all. On Linux it
  needs the autotools stack on top of the base dependencies:

  ```bash
  sudo apt install -y autoconf automake libtool libltdl-dev \
      autoconf-archive libjson-c-dev uuid-dev
  ```

  (`libltdl-dev` matters: tpm2-tss's `configure.ac` uses the
  `LT_LIB_DLLOAD` macro, which Debian and Ubuntu ship in
  `libltdl-dev`'s `ltdl.m4`, not in the base `libtool` package.
  Without it, `bootstrap` fails with "possibly undefined macro:
  LT_LIB_DLLOAD". `uuid-dev` is a plain configure-time requirement
  of tpm2-tss.)

  The vendored libraries are built static-only, so the resulting
  binary embeds the tss2 core (4.2.3 when staged as above) and has no `libtss2-*.so`
  runtime dependency; at runtime only the small TCTI module (for
  example `libtss2-tcti-device.so.0` on Linux, from the distro's
  tpm2-tss packages) is loaded when a TPM slot is actually used.
  The repo's `.cargo/config.toml` sets `TSS2_*_STATIC=1` so the
  probe emits the complete, correctly ordered static link closure
  (including `-lcrypto`); build from the workspace root so that
  config applies, or export those variables yourself.
  The jammy and noble release lanes and the Windows release
  binaries are built this way (see
  `.github/workflows/release.yml`); the Windows specifics are in
  the Windows section below.

  Portability note: the embedded tpm2-tss calls OpenSSL through
  the build host's `libcrypto`, so it inherits that build's
  feature set. Ubuntu and Debian compile OpenSSL with SM4;
  Fedora and RHEL do not, so a `bundled-tpm` binary built on
  Ubuntu references `EVP_sm4_cfb128` and aborts with a symbol
  lookup error the moment it starts on Fedora. If the binary
  must run on Fedora/RHEL (the release lanes do this for the
  .rpm artifacts), export `CFLAGS=-DOPENSSL_NO_SM4` before
  building: tpm2-tss guards all SM4 code behind that macro and
  falls back to "SM4 not implemented" at runtime. LUKSbox only
  negotiates AES-CFB TPM sessions, so the feature loss is nil.

### Optional, app icons

The Windows `.exe` icon and the macOS `.app` icon are derived from
`crates/luksbox-gui/assets/icon.png` by `scripts/build_icons.sh`
(needs ImageMagick). The script writes:

- `crates/luksbox-gui/assets/icon.ico` - embedded into `luksbox-gui.exe`
  by the GUI crate's `build.rs` via the `winresource` crate.
- `crates/luksbox-gui/assets/icon.icns` - copied into the macOS .app
  bundle's `Contents/Resources/`.

Both files are `.gitignored`. Run the script once after a fresh
checkout if you want the embedded `.exe` icon:

```bash
bash scripts/build_icons.sh
```

`cargo build` works without it (the build script just emits a warning
and skips the icon embed). On Linux there's nothing to generate, the
window/launcher icon comes from `assets/icon.png` directly via
`dist/luksbox.desktop` + `eframe`'s runtime icon API.

---

## Native build, Linux

### Build dependencies (Debian / Ubuntu)

```bash
sudo apt update
sudo apt install -y \
    build-essential pkg-config clang \
    libfido2-dev libssl-dev libudev-dev zlib1g-dev \
    libfuse3-dev
```

For the GUI (egui + GTK3 file picker via `rfd`):

```bash
sudo apt install -y libgtk-3-dev
```

### Build dependencies (Fedora / RHEL)

```bash
sudo dnf install -y \
    gcc clang pkgconfig \
    libfido2-devel openssl-devel systemd-devel zlib-devel \
    fuse3-devel
# GUI:
sudo dnf install -y gtk3-devel
```

### Build dependencies (Arch)

```bash
sudo pacman -S --needed \
    base-devel clang pkgconf \
    libfido2 openssl systemd-libs zlib \
    fuse3
# GUI:
sudo pacman -S --needed gtk3
```

### Build

```bash
git clone <repo-url> luksbox && cd luksbox
cargo build --release -p luksbox-cli                 # CLI, with libfido2
cargo build --release -p luksbox-gui                 # GUI
cargo build --release --no-default-features          # software-only (no libfido2)
```

Binaries land in `target/release/luksbox` and `target/release/luksbox-gui`.

### Smoke test

```bash
cargo test --workspace --exclude luksbox-fuzz --exclude luksbox-fuzz-afl
./target/release/luksbox --help
```

---

## Native build, macOS

Works on both Intel (`x86_64-apple-darwin`) and Apple Silicon
(`aarch64-apple-darwin`). Build naturally for whichever Mac you're on.

### Build dependencies

1. **Xcode Command Line Tools** (provides `clang`, `cc`, headers):
   ```bash
   xcode-select --install
   ```

2. **Homebrew + libfido2 + pkg-config**:
   ```bash
   /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
   brew install libfido2 pkg-config
   ```

3. **A FUSE provider** (required for the `mount` subcommand). Pick one:

   **FUSE-T (recommended, kext-free):**
   ```bash
   brew tap macos-fuse-t/homebrew-cask
   brew trust --cask macos-fuse-t/cask/fuse-t   # Homebrew versions that ask for it
   brew install --cask fuse-t
   ```
   FUSE-T (https://www.fuse-t.org/) uses an NFS-over-loopback
   transport so it doesn't need a kernel extension - no Privacy &
   Security prompt, no Apple-Silicon Reduced-Security dance. Just
   install and `luksbox mount` works directly. Bound from Rust via
   the in-tree `luksbox-fuse-t` crate which bindgens against
   `<fuse_t/fuse.h>` at build time. **Cargo feature: `fuse-t`.**

   **macFUSE (legacy fallback):**
   ```bash
   brew install --cask macfuse
   ```
   macFUSE installs a kernel extension that macOS blocks by default.
   On first install, approve it under **System Settings -> Privacy &
   Security**, then reboot. **Apple Silicon** also needs the
   security policy lowered to "Reduced Security" via Recovery Mode
   first (boot holding the power button, -> Options ->
   Startup Security Utility -> Reduced Security -> check "Allow user
   management of kernel extensions from identified developers").
   Both are one-time per-machine setup. Bound via the upstream
   `fuser` crate (libfuse2 ABI). **Cargo feature: `fuse`.**

   The two backends are mutually exclusive at link time (incompatible
   libfuse versions in the same binary). Without either provider the
   CLI still builds and every subcommand *except* `mount` works.

   **Backend auto-selection at build time.** `scripts/build_release.sh`
   and `.github/workflows/release.yml` probe in this order:
   1. FUSE-T (`fuse-t.pc` in `/usr/local/lib/pkgconfig` or
      `/opt/homebrew/lib/pkgconfig`) -> enables the `fuse-t` feature.
   2. macFUSE (`fuse.pc` in those dirs or
      `/Library/Frameworks/macFUSE.framework/Versions/A/lib/pkgconfig`)
      -> enables the `fuse` feature.
   3. Neither -> mount support compiled out.

   For plain `cargo build`: the workspace defaults
   `["hardware", "fuse", "winfsp"]` give you the macFUSE path
   automatically. To opt into FUSE-T:
   ```bash
   cargo build --release -p luksbox-cli \
       --no-default-features --features hardware,fuse-t,winfsp
   ```

### Plumb pkg-config

Homebrew's prefix differs between Intel and Apple Silicon:

```bash
# Apple Silicon
export PKG_CONFIG_PATH="$(brew --prefix libfido2)/lib/pkgconfig:$(brew --prefix openssl@3)/lib/pkgconfig"
# Intel, same line works because `brew --prefix` resolves correctly
```

Add that line to your `~/.zshrc` if you'll be rebuilding often.

### Build

```bash
git clone <repo-url> luksbox && cd luksbox
cargo build --release -p luksbox-cli
cargo build --release -p luksbox-gui
```

If `cargo build` complains it can't find `fido.h`, your
`PKG_CONFIG_PATH` isn't set, re-export it.

The flavour release builds ship, with FUSE-T and the Secure Enclave
(the Secure Enclave backend needs `swiftc`, from the Xcode Command Line
Tools; without it the build silently falls back to a stub that refuses
Secure Enclave keyslots at run time):

```bash
cargo build --release -p luksbox-cli -p luksbox-gui --no-default-features \
  --features luksbox-cli/hardware,luksbox-cli/fuse-t,luksbox-gui/hardware,luksbox-gui/fuse-t
```

- **FUSE-T library path.** `libfuse-t.dylib` is installed as
  `@rpath/libfuse-t.dylib`; the CLI and GUI build scripts add FUSE-T's
  library folder (from `FUSE_T_LIB_DIR`, `PKG_CONFIG_PATH`,
  `/usr/local/lib` or `/opt/homebrew/lib`) to the binaries' rpath, so a
  local build runs as is. Before 0.7.0-rc.1 it aborted with "Library not
  loaded: @rpath/libfuse-t.dylib" unless `DYLD_FALLBACK_LIBRARY_PATH`
  was set. Test binaries of other crates linking FUSE-T still need
  `DYLD_FALLBACK_LIBRARY_PATH=/usr/local/lib` (as in CI). Release
  bundles rewrite the reference with dylibbundler.
- **Hardware AES on Apple Silicon.** `.cargo/config.toml` builds the
  `aes` / `polyval` crates with `--cfg aes_armv8 --cfg polyval_armv8`
  for `aarch64-apple-darwin` (and Linux aarch64), without which they
  run in software: about 2.7x slower for the default cipher. A
  `RUSTFLAGS` environment variable replaces those per-target flags;
  if you set one, add the two cfgs to it.

### Universal binary (Intel + Apple Silicon in one)

```bash
rustup target add x86_64-apple-darwin aarch64-apple-darwin
cargo build --release --target x86_64-apple-darwin -p luksbox-cli
cargo build --release --target aarch64-apple-darwin -p luksbox-cli
mkdir -p dist/macos-universal
lipo -create -output dist/macos-universal/luksbox \
    target/x86_64-apple-darwin/release/luksbox \
    target/aarch64-apple-darwin/release/luksbox
file dist/macos-universal/luksbox        # -> "Mach-O universal binary with 2 architectures"
```

---

## Native build, Windows

Two flavours: **MSVC** (recommended, matches the official release)
and **MSYS2 / MinGW** (works with the same scripts you'd use on
Linux).

### MSVC build (recommended)

1. **Install Rust with the MSVC toolchain** from <https://rustup.rs>.
   Pick `x86_64-pc-windows-msvc` when prompted.

2. **Install the Visual Studio Build Tools** (the C compiler + Windows
   SDK rustup will use):
   - Download the [Build Tools for Visual Studio](https://visualstudio.microsoft.com/downloads/#build-tools-for-visual-studio-2022).
   - In the installer pick **"Desktop development with C++"**,
     that gives you `cl.exe`, `link.exe`, the Windows 10/11 SDK,
     and CMake.

3. **Install vcpkg + libfido2** (built once, reused by every cargo build):
   ```powershell
   git clone https://github.com/microsoft/vcpkg "$env:USERPROFILE\vcpkg"
   & "$env:USERPROFILE\vcpkg\bootstrap-vcpkg.bat"
   & "$env:USERPROFILE\vcpkg\vcpkg.exe" install libfido2:x64-windows-static-md
   $env:VCPKG_ROOT     = "$env:USERPROFILE\vcpkg"
   $env:VCPKGRS_TRIPLET = "x64-windows-static-md"
   ```
   The `vcpkg` Rust crate (used by `luksbox-fido2/build.rs`) will
   pick up `$VCPKG_ROOT` and `$VCPKGRS_TRIPLET` and link statically
   against libfido2 + its transitive deps (libcbor, libcrypto, zlib,
   hidapi).

4. **Install LLVM** (provides `libclang.dll` that `bindgen` needs):
   ```powershell
   winget install LLVM.LLVM
   $env:LIBCLANG_PATH = "C:\Program Files\LLVM\bin"
   ```

5. **WinFsp** (only for the `mount` subcommand):
   - Download and install **WinFsp 2.2 or later** from <https://winfsp.dev>.
     This installs the kernel driver (needed at runtime) and the dev
     headers (needed at build time for the `winfsp_wrs` crate).
   - To verify both build-time and runtime work end-to-end:
     ```powershell
     cargo test --release -p luksbox-mount --test winfsp_mount -- --test-threads=1
     ```
     This mounts a real luksbox vault on a free drive letter, queries
     it via Win32, and tears it down - so a green run proves the
     SDK + driver + Rust binding pipeline are all wired up correctly.
     See [`crates/luksbox-mount/src/winfsp.rs`](crates/luksbox-mount/src/winfsp.rs)
     for the gotchas the WinFsp adapter has hit on Win11 / WinFsp 2.x
     (the file's top-level docstring catalogues them).

6. **TPM 2.0 keyslots (optional, `--features bundled-tpm`)**:
   the default build ships without the TPM backend; the
   `bundled-tpm` feature compiles tpm2-tss from source with MSBuild
   during `cargo build` (Windows has no system tpm2-tss) and talks
   to the chip through the in-box TBS broker at runtime - no
   driver, no admin rights. Three things to stage first:

   ```powershell
   # a. tpm2-tss 4.2.3 source at a SHORT path (deep paths trip
   #    MSBuild's file tracker with an inscrutable MSB6003; the
   #    repo snapshot is required - the autotools dist tarball
   #    omits the VS solution). Same version the release builds pin.
   Invoke-WebRequest -Uri "https://github.com/tpm2-software/tpm2-tss/archive/refs/tags/4.2.3.zip" -OutFile "$env:TEMP\t2t.zip"
   Expand-Archive "$env:TEMP\t2t.zip" -DestinationPath "$env:TEMP\t2t"
   $env:TPM2_TSS_SOURCE_PATH = "$env:TEMP\t2t\tpm2-tss-4.2.3"
   # The tss-esapi-sys build script runs MSBuild without a platform,
   # and the 4.2 solutions list ARM first; make it build x64:
   $env:Platform = "x64"

   # b. OpenSSL 3 with x64 import libs (tss2-esys links libcrypto.lib
   #    and libssl.lib from <dir>\lib\VC\x64\MD, headers from
   #    <dir>\include). Use a supported branch; the release builds
   #    compile 3.5 LTS from source (the recipe is in
   #    .github/actions/stage-tpm2-tss/action.yml). For a local build,
   #    the ShiningLight installer and the portable
   #    FireDaemon zip both work
   #    (https://kb.firedaemon.com/support/solutions/articles/4000121705);
   #    copy the two .lib files into lib\VC\x64\MD if your layout keeps
   #    them in lib\. tpm2-tss's VS solution hardcodes the OpenSSL
   #    location, so patch it:
   $props = "$env:TPM2_TSS_SOURCE_PATH\src\tss2-esys\openssl.props"
   (Get-Content $props -Raw) -replace '<OpenSslDir>[^<]*</OpenSslDir>', '<OpenSslDir><your-openssl-x64-dir></OpenSslDir>' | Set-Content $props -NoNewline

   # c. libclang for bindgen. LLVM's install works (step 4 above);
   #    so does the copy inside VS 2022:
   $env:LIBCLANG_PATH = "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\Llvm\x64\bin"
   ```

   Then build with the feature and, before RUNNING the binaries,
   put the produced DLLs on PATH (the release artifacts bundle
   them; a local build reads them from the tpm2-tss build output):

   ```powershell
   cargo build --release -p luksbox-cli --features bundled-tpm
   $env:PATH = "$env:TPM2_TSS_SOURCE_PATH\x64\Release;<your-openssl-x64-dir>\bin;$env:PATH"

   # Live seal/unseal smoke against the machine's real TPM
   # (transient objects only - nothing persisted, no lockout risk):
   cargo run --release -p luksbox-tpm --features bundled-tpm --example tpm_smoke
   ```

   DLL closure to keep next to the .exe when distributing:
   `tss2-esys.dll`, `tss2-sys.dll`, `tss2-mu.dll`,
   `tss2-tctildr.dll`, `tss2-tcti-tbs.dll` (dlopen()ed at runtime,
   never in an import table, still required), and
   `libcrypto-3-x64.dll`.

7. **Build**:
   ```powershell
   git clone <repo-url> luksbox
   cd luksbox
   cargo build --release -p luksbox-cli
   cargo build --release -p luksbox-gui
   ```
   Binaries: `target\release\luksbox.exe`, `target\release\luksbox-gui.exe`.

### MSYS2 / MinGW build (alternative)

1. Install [MSYS2](https://www.msys2.org), open the **MSYS2 MINGW64**
   shell, then:
   ```bash
   pacman -Syu
   pacman -S --needed mingw-w64-x86_64-toolchain mingw-w64-x86_64-clang \
                      mingw-w64-x86_64-pkgconf mingw-w64-x86_64-libfido2 \
                      mingw-w64-x86_64-rust git
   ```
2. From the same shell:
   ```bash
   git clone <repo-url> luksbox && cd luksbox
   cargo build --release -p luksbox-cli
   ```
   The `--features fido2-hardware` build works because mingw-w64 has
   its own libfido2 package. WinFsp is still required separately for
   `mount`. TPM keyslots (`hardware` / `bundled-tpm`) are NOT
   available on MinGW: tss-esapi-sys supports only the MSVC targets
   on Windows - use the MSVC build above for TPM support.

---

## Static Linux CLI (musl)

A single `luksbox` binary with no shared-library dependencies, for any
x86_64 / aarch64 distribution (GitHub issue #34). It is built
`--no-default-features --features fuse` against the musl target:

- **Included:** every passphrase, hybrid post-quantum and deniable
  feature of the CLI and the `luksbox wizard` TUI, and `luksbox mount`.
  The FUSE support is pure Rust (no libfuse link) and only needs the
  `fusermount3` helper (package `fuse3`) and `/dev/fuse` at runtime.
- **Not included:** FIDO2 security keys and TPM 2.0 keyslots. They need
  system C libraries (libfido2 + libudev, tpm2-tss) that cannot be
  linked statically across distributions; use the packages for those.

```bash
scripts/build_static_musl.sh                    # this Linux host's arch
scripts/build_static_musl.sh --arch aarch64 --docker   # any host with Docker, macOS included
```

The script refuses a binary that is not statically linked and writes
`dist-static/luksbox-vX.Y.Z-<arch>-linux-musl-static.tar.gz`. Every
release attaches the same tarballs (the `static-linux` job in
`release.yml`), also under a version-less name, so this link always
points at the newest release:

    https://github.com/penthertz/LUKSbox/releases/latest/download/luksbox-x86_64-unknown-linux-musl.tar.gz

## GUI AppImage

`scripts/build_appimage.sh` packages a built `luksbox-gui` into an
AppImage. The release workflow's `appimage` job builds it on Ubuntu
22.04 (an AppImage still uses the host's glibc, so it is built on the
oldest one supported: glibc 2.35) with the same features as the jammy
packages: FIDO2, TPM 2.0 (`bundled-tpm`) and `mount`.

- **Bundled:** libfido2, libcbor and libcrypto (license files under
  `usr/share/licenses/`), found through an `$ORIGIN` rpath rather than
  `LD_LIBRARY_PATH`, so the programs the GUI starts (file manager,
  `fusermount3`) never load them.
- **From the host:** glibc, libudev (FIDO2 keys also need the host's
  udev rules, shipped by every mainstream distribution), zlib, the
  graphics stack (OpenGL / EGL / Wayland / X11, loaded at run time),
  `fusermount3` for `mount`, and for TPM slots the `tss` group / udev
  rules plus `libtss2-tcti-device`.
- **Runtime:** the static AppImage runtime, so no `libfuse2` is needed
  to start it; `--appimage-extract-and-run` works without FUSE at all.
- appimagetool and the runtime are pinned by version and SHA-256 inside
  the script.

```bash
cargo build --profile release-hardened -p luksbox-gui \
    --no-default-features --features bundled-tpm,fuse --target x86_64-unknown-linux-gnu
scripts/build_appimage.sh --bin target/x86_64-unknown-linux-gnu/release-hardened/luksbox-gui
```

## Cross-compiling from Linux

Use [`scripts/build_release.sh`](scripts/build_release.sh), it covers
all 5 targets and prints clear setup hints when a tool is missing. This
section explains the prerequisites for each target so the script can
actually do its work.

### Linux x86_64 -> Linux arm64

```bash
sudo apt install -y gcc-aarch64-linux-gnu
rustup target add aarch64-unknown-linux-gnu
```

For `--features hardware` (libfido2 link against the arm64 sysroot),
also enable arm64 multiarch:

```bash
sudo dpkg --add-architecture arm64
sudo apt update
sudo apt install -y \
    libfido2-dev:arm64 libssl-dev:arm64 libudev-dev:arm64 zlib1g-dev:arm64
```

The script auto-sets `PKG_CONFIG_ALLOW_CROSS=1`,
`PKG_CONFIG_PATH=/usr/lib/aarch64-linux-gnu/pkgconfig`, and
`PKG_CONFIG_SYSROOT_DIR=/`.

```bash
scripts/build_release.sh --targets linux-arm64
```

### Linux x86_64 -> Windows x86_64 (MinGW)

```bash
sudo apt install -y mingw-w64
rustup target add x86_64-pc-windows-gnu
```

**Caveat, libfido2 on mingw cross**: Debian doesn't package libfido2
for the mingw cross-toolchain, so by default
`scripts/build_release.sh` builds the windows target with
`--no-default-features` (no FIDO2 hardware support). Three ways to
get a hardware-enabled Windows binary:

- **Recommended (clean)**: build on a real Windows host using the MSVC
  instructions above, or run `scripts/build_release.sh --gh-dispatch`
  to let the GitHub Actions runner build it with vcpkg.

- **MSYS2 prebuilt packages**: MSYS2 ships precompiled
  `mingw-w64-x86_64-libfido2` (and its transitive deps: libcbor,
  OpenSSL, zlib, hidapi). The helper script
  [`scripts/setup_mingw_libfido2.sh`](scripts/setup_mingw_libfido2.sh)
  fetches them, extracts a local sysroot, and prints the env vars
  `luksbox-fido2/build.rs` understands:
  ```bash
  sudo apt install -y zstd clang
  source <(scripts/setup_mingw_libfido2.sh)                # downloads if needed,
                                                            # then exports env
  scripts/build_release.sh --targets windows-amd64 --gui   # now with libfido2
  ```
  The sysroot lives in `~/.cache/luksbox/mingw-libfido2`. Re-run the
  setup periodically to pick up new libfido2 releases.

- **DIY from source**: cross-build libfido2 + libcbor + OpenSSL with
  mingw yourself and point `LIBFIDO2_LIB_DIR` /
  `LIBFIDO2_INCLUDE_DIR` at the result. Several hours of plumbing,
  only worth it if you can't use any of the above.

**Caveat, WinFsp on mingw cross**: the `mount` subcommand on Windows
links against the WinFsp 2.x SDK. **The MinGW cross-build from Linux
does NOT include WinFsp**, and `luksbox mount` on the resulting `.exe`
returns `MountError::Unsupported`. Every other subcommand (open, ls,
get, put, mkdir, rm, rotate-mvk, enroll, ...) works normally.

Why it doesn't work: `winfsp_wrs_sys`'s `build.rs` decides whether to
emit link directives based on `cfg!(target_os = "windows")`, which
evaluates against the *host* the build script runs on, not the
*target* being built. From a Linux host that returns false, so cargo
never adds `-L`/`-l` for WinFsp, and the linker fails on the first
`Fsp*` symbol. The
[`scripts/setup_mingw_winfsp.sh`](scripts/setup_mingw_winfsp.sh)
helper exists for the day someone patches winfsp_wrs_sys to be
target-conditional; until then, exporting `WINFSP_INC`/`WINFSP_LIB`
won't help.

Three working alternatives for a `mount`-capable Windows binary:

- **`--gh-dispatch`** (recommended): runs `release.yml` on a real
  Windows runner with vcpkg + WinFsp SDK. Produces a working `.exe`
  with no host-side setup.
- **Build natively on Windows** following the MSVC instructions above.
- **Skip mount**: stick with the cross-build's CLI/GUI, accept that
  `mount` returns "not supported". For most use cases (CLI commands,
  GUI file browser) this is fine.

```bash
scripts/build_release.sh --targets windows-amd64           # CLI + libfido2,
                                                            # no mount
```

### Linux x86_64 -> macOS (Intel + Apple Silicon)

This needs **osxcross**, a third-party toolchain that lets you target
Mach-O from Linux. **Apple's license forbids redistributing the macOS
SDK**, so you have to fetch it yourself from a Mac (or your Apple
Developer Downloads page) and let osxcross repackage it.

#### One-time osxcross setup

```bash
# 1. Build prerequisites
sudo apt install -y clang cmake patch python3 libssl-dev lzma-dev libxml2-dev

# 2. Get the toolchain source
git clone https://github.com/tpoechtrager/osxcross
cd osxcross

# 3. Obtain the macOS SDK (Apple license, you provide it):
#    - On a Mac: cd /Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs
#      then `tar -czf MacOSX14.sdk.tar.gz MacOSX14.sdk` and copy it over.
#    - Or download Xcode_*.xip from https://developer.apple.com/download
#      and run `tools/gen_sdk_package.sh` from osxcross.
mv MacOSX14.sdk.tar.gz tarballs/

# 4. Build the cross-toolchain (~30 min)
UNATTENDED=1 ./build.sh

# 5. Export so the build script finds it
export OSXCROSS_ROOT="$PWD/target"
export PATH="$OSXCROSS_ROOT/bin:$PATH"
```

#### libfido2 in the cross sysroot

osxcross ships an `osxcross-macports` wrapper that fetches and unpacks
prebuilt MacPorts packages into `$OSXCROSS_ROOT/macports/pkgs`:

```bash
"$OSXCROSS_ROOT/bin/osxcross-macports" install libfido2
```

The script auto-discovers this and sets `PKG_CONFIG_PATH` /
`PKG_CONFIG_SYSROOT_DIR` to point at the MacPorts tree.

#### Build

```bash
rustup target add x86_64-apple-darwin aarch64-apple-darwin
scripts/build_release.sh --targets macos-amd64,macos-arm64
```

If you don't want to deal with osxcross, two cleaner options:
- Build natively on a Mac (instructions above).
- Trigger CI: `scripts/build_release.sh --gh-dispatch`.

### `cross` (Docker) as an alternative

Every non-host target the script supports can be routed through
[`cross`](https://github.com/cross-rs/cross) instead of the native
toolchain, useful if you'd rather pull a Docker image than apt-install
a multi-GB cross-compiler:

```bash
cargo install cross --git https://github.com/cross-rs/cross
scripts/build_release.sh --use-cross --targets linux-arm64,windows-amd64
```

`cross` doesn't help for macOS targets (no Apple SDK in any image).

---

## CI release (no local toolchain needed)

The repo ships [`.github/workflows/release.yml`](.github/workflows/release.yml)
which builds Linux amd64, Windows amd64 (MSVC), macOS Intel and macOS
Apple Silicon on real runners with full libfido2 support. Trigger it:

```bash
scripts/build_release.sh --gh-dispatch        # needs `gh` CLI authed
# or, on the GitHub UI: Actions -> Release -> "Run workflow"
# or, on a tag push:    git tag v0.1.x && git push --tags
```

Artifacts attached to each GitHub Release:

| Target | Artifact | Notes |
|---|---|---|
| Linux x86_64 / aarch64 | `luksbox-vX.Y.Z-<arch>-linux-<jammy\|noble\|trixie\|resolute>.tar.gz` | CLI + GUI built against that distro release's libraries; extract, run `./install.sh` (offers TPM perm setup if a TPM is present) |
| Linux x86_64 / aarch64 (packages) | `luksbox_*.deb` per codename, `luksbox-*.rpm` | `apt install ./...deb` / `dnf install ./...rpm` |
| Linux x86_64 / aarch64 (GUI AppImage) | `luksbox-vX.Y.Z-<arch>.AppImage`, also as `LUKSbox-<arch>.AppImage` | single-file GUI for any glibc 2.35+ distribution (see [GUI AppImage](#gui-appimage)) |
| Linux x86_64 / aarch64 (static CLI) | `luksbox-vX.Y.Z-<arch>-linux-musl-static.tar.gz`, also as `luksbox-<arch>-unknown-linux-musl.tar.gz` | one static binary for any distribution, no FIDO2 / TPM (see [Static Linux CLI](#static-linux-cli-musl)) |
| macOS aarch64 (.dmg) | `luksbox-vX.Y.Z-aarch64-macos.dmg` | drag .app to /Applications, libfido2 bundled inside |
| macOS aarch64 (portable) | `luksbox-vX.Y.Z-aarch64-macos-portable.tar.gz` | bare CLI + GUI binaries, no .app, no Gatekeeper quarantine |
| Windows x86_64 (installer) | `luksbox-vX.Y.Z-x86_64-windows.msi` | double-click, .lbx association + Start menu + PATH |
| Windows x86_64 (portable) | `luksbox-vX.Y.Z-x86_64-windows.zip` | unzip, run, no install |
| All targets | `SHA256SUMS.txt` | `sha256sum -c` to verify |

The macOS **portable .tar.gz** is the .dmg's binaries flattened into
a `bin/` + `Frameworks/` layout. Use it when you don't want to deal
with the .app bundle, the Gatekeeper "downloaded from the internet"
warning, or the `com.apple.quarantine` xattr - extracting via
`tar xzf` from Terminal does not propagate quarantine to the
extracted files. Run in place with `./bin/luksbox` /
`./bin/luksbox-gui`; do NOT move `bin/luksbox` alone into
`/usr/local/bin` because the bundled dylibs are referenced via
`@executable_path/../Frameworks/` and the relative path only
resolves from inside the extracted tree. The archive ships with a
`README-MACOS.txt` that spells this out.

Both macOS artifacts ship with FUSE support compiled in iff the CI
runner had macFUSE installed when the workflow ran, see "macFUSE"
under [Native build, macOS](#native-build-macos).

### Optional, code signing + notarization

Without certs the workflow still builds usable artifacts, but:
- macOS shows a Gatekeeper warning at first launch (right-click -> Open).
- Windows shows a SmartScreen warning ("Windows protected your PC").
- The MSI installs without complaint but the .exe inside is unsigned.

To turn on signing, add these GitHub Actions repository secrets:

**macOS** (Apple Developer Program, $99/yr):
- `APPLE_DEV_ID_CERT_P12_BASE64`, the .p12 export of your Developer ID Application certificate, base64-encoded
- `APPLE_DEV_ID_CERT_PASSWORD`, the password used when exporting the .p12
- `APPLE_DEV_ID_IDENTITY`, the certificate's Common Name (e.g. `Developer ID Application: Penthertz (TEAMID)`)
- `APPLE_NOTARY_USER`, your Apple ID
- `APPLE_NOTARY_PASSWORD`, an app-specific password from appleid.apple.com
- `APPLE_NOTARY_TEAM_ID`, your Apple Developer Team ID

**Windows** (any Authenticode certificate):
- `WINDOWS_PFX_BASE64`, the .pfx file base64-encoded
- `WINDOWS_PFX_PASSWORD`, the password protecting the .pfx

The `if:` guards on each signing step are `secrets.X != ''` so the
build silently skips the step on forks / CI runs without secrets.

---

## Runtime dependencies (end users)

What a user needs **installed** to run a prebuilt `luksbox` binary,
i.e., what *isn't* statically linked.

### Linux (Debian / Ubuntu)

```bash
sudo apt install -y \
    libfido2-1            \  # FIDO2 / YubiKey support
    libfuse3-3            \  # for `luksbox mount`
    libgtk-3-0               # only if you use luksbox-gui
```

`libssl3`, `libudev1`, `zlib1g` are part of any modern desktop install
but listed here for reference.

### Linux (Fedora / RHEL)

```bash
sudo dnf install -y libfido2 fuse3-libs gtk3
```

### Linux (Arch)

```bash
sudo pacman -S --needed libfido2 fuse3 gtk3
```

### macOS

If you installed via the **official .dmg release**, libfido2 is
bundled inside `LUKSbox.app/Contents/Frameworks/`. No `brew install`
required for the GUI / CLI to start.

If you grabbed the **portable .tar.gz** release
(`luksbox-vX.Y.Z-aarch64-macos-portable.tar.gz`), libfido2 + its
transitive deps are bundled under the extracted `Frameworks/`
directory next to `bin/`. Run from the extracted tree
(`./bin/luksbox`); no Homebrew install needed for FIDO2 to work.

For `luksbox mount` (either release flavor), you need a FUSE
provider installed system-wide. Pick one:

**FUSE-T (recommended, kext-free):**
```bash
brew tap macos-fuse-t/homebrew-cask
brew trust --cask macos-fuse-t/cask/fuse-t   # Homebrew versions that ask for it
brew install --cask fuse-t
```
Recent Homebrew refuses casks from a third-party tap until you trust
them ("Refusing to load cask ... from untrusted tap"); the `brew trust`
line trusts this one cask, not the whole tap.
No kernel extension, no Privacy & Security prompt, no Apple-Silicon
Reduced-Security dance. Just install and mount works.

**macFUSE (legacy):**
```bash
brew install --cask macfuse
```
macFUSE installs a kernel extension. Approve it under **System
Settings -> Privacy & Security** on first prompt and reboot. Apple
Silicon also requires lowering the security policy to "Reduced
Security" via Recovery Mode -> Startup Security Utility first. One-
time per-machine setup; mount works after that.

If you built from source, or want the bare CLI on PATH:

```bash
brew install libfido2
# Pick one:
brew tap macos-fuse-t/homebrew-cask && brew trust --cask macos-fuse-t/cask/fuse-t && brew install --cask fuse-t   # kext-free
brew install --cask macfuse                                         # kext-based
```

The shipped binary auto-detects whichever provider is installed at
build time (FUSE-T preferred). See the build-from-source section
above for the Cargo feature matrix.

### Windows

- **libfido2**: bundled (statically linked when built via the official
  release workflow); no separate install.
- **WinFsp 2.2 or later** (older versions have known
  vulnerabilities): install from <https://winfsp.dev/rel/>,
  required for the `mount` subcommand. Without it, `mount` returns a
  clear "WinFsp driver not present" error and every other subcommand
  works.
- **TPM 2.0**: nothing to install. The release artifacts bundle the
  tpm2-tss DLLs (`tss2-*.dll` + `libcrypto-3-x64.dll`) next to the
  .exe, and chip access goes through TPM Base Services, the broker
  built into every supported Windows - no driver, no admin rights.
  The chip itself is guaranteed on Windows 11 hardware (it's part of
  the launch floor); on older machines check `Get-Tpm` / `tpm.msc`.

### Hardware (optional but recommended)

A FIDO2-capable security key with the **hmac-secret** extension,
YubiKey 5 series (USB-A, USB-C, NFC, Nano, Bio), SoloKey 2, OnlyKey,
Token2, Nitrokey 3 / FIDO2, etc. The CLI/GUI also works without one
(passphrase + optional PQ-KEM seed).

On Linux, plug-and-play udev rules ship with `libfido2`; on Wayland
desktops you typically also want:

```bash
sudo apt install -y fido2-tools          # `fido2-token -L` to list keys
```

---

## Verifying a build

Whichever path you used:

```bash
./luksbox --version
./luksbox info <vault.lbx>            # smoke test against a vault
cargo test --workspace                  # if you built from source
```

The full security-regression matrix runs as 10 named gate suites in
[`.github/workflows/ci.yml`](.github/workflows/ci.yml); see
[`TESTING.md`](TESTING.md) for instructions on running them locally.

---

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `error: linking with cc failed: cannot find -lfido2` | libfido2 not installed for the build target. Linux: `apt install libfido2-dev`. macOS: `brew install libfido2` + export `PKG_CONFIG_PATH`. Windows: `vcpkg install libfido2:x64-windows-static-md` + set `VCPKG_ROOT`. |
| `bindgen ... cannot find libclang.so` | Install `clang`/LLVM: Linux `apt install clang`; Windows `winget install LLVM.LLVM` + `LIBCLANG_PATH=C:\Program Files\LLVM\bin`. |
| `no such file or directory: fuse3.h` | Linux: `apt install libfuse3-dev`. macOS: install a FUSE provider (`brew tap macos-fuse-t/homebrew-cask && brew trust --cask macos-fuse-t/cask/fuse-t && brew install --cask fuse-t` for kext-free, or `brew install --cask macfuse` for the legacy kext-based path) - needed at build *and* runtime. |
| `the WinFsp driver is not present` at runtime | Install WinFsp 2.2 or later from <https://winfsp.dev/rel/>. |
| Cross-build for arm64 errors `pkg-config has not been configured to support cross-compilation` | The build script handles this for you, set `PKG_CONFIG_ALLOW_CROSS=1` if invoking cargo by hand. |
| osxcross compile fails with `gen_sdk_package.sh` errors | You're missing the SDK tarball under `tarballs/`. Apple license forbids us from shipping it; see the macOS cross section. |
| `accesskit` crate not found when building the GUI | Stale `Cargo.lock`: `cargo update -p egui` or `rm Cargo.lock && cargo build`. |

For anything else, see [`DEVELOPMENT.md`](DEVELOPMENT.md) and
[`TESTING.md`](TESTING.md).
