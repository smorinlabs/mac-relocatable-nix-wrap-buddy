# mac-relocatable-nix-wrap-buddy

Testing Mach-O entry-point stubbing and load-command injection on Apple Silicon `arm64` as the macOS counterpart to Linux `wrap-buddy`.

Part of the [`smorinlabs/mac-relocatable-nix`](https://github.com/smorinlabs/mac-relocatable-nix) experiment series.

## Inspiration

This experiment investigates how Mic92's Linux ELF binary patcher [`wrap-buddy`](https://github.com/Mic92/wrap-buddy)—analyzed by Farid Zakaria during TacoSprint 2026 in [*Hijacking ELF entry points for NixOS compatibility or WTF is wrap-buddy?*](https://fzakaria.com/2026/06/22/hijacking-elf-entry-points-for-nixos-compatibility-or-wtf-is-wrap-buddy)—translates to macOS Mach-O on Apple Silicon (`arm64`).

On Linux ELF, `wrap-buddy` avoids brittle `patchelf` layout edits by:

1. Converting `PT_INTERP` to `PT_NULL` so the kernel launches the binary statically without `ld.so`.
2. Overwriting `_start` with a ~400-byte stub (saving the original bytes in `.binary.wrapbuddy`).
3. At runtime, restoring the saved `_start` bytes back over `__TEXT` in memory, synthesizing `DT_RUNPATH`, mapping `ld.so`, rewriting `auxv`, and jumping into `ld.so`.

## Approach

This repository tests both **where literal Linux `wrap-buddy` hits hard Apple Silicon `arm64` / XNU walls** and **what Mach-O-native binary patching mechanism achieves the same goal without touching `LC_LOAD_DYLIB`**:

- **Probe 4A (`strip-dylinker`):** Removes `LC_LOAD_DYLINKER` (the Mach-O counterpart to `PT_INTERP -> PT_NULL`) and re-signs ad-hoc to test whether XNU permits bypassing `/usr/lib/dyld`.
- **Probe 4B (`test_wx_selfmod.c`):** Calls `mprotect()` on the process's own signed `__TEXT` page (`PROT_READ|PROT_WRITE|PROT_EXEC` and `PROT_READ|PROT_WRITE`) to test whether in-memory `_start` byte restoration is permitted on `arm64`.
- **Probe 4C (`hijack-lc-main`):** Redirects `LC_MAIN.entryoff` into an injected ARM64 trampoline (`NOP; NOP; B <orig_main>`) in `__TEXT` padding without runtime self-modification.
- **Probe 4D (`inject-dyld-env`):** Appends a 64-byte `LC_DYLD_ENVIRONMENT` (`0x27`) load command containing `DYLD_LIBRARY_PATH=@loader_path/../../.reloc-libs` directly into the binary's existing Mach-O header padding (Nixpkgs Darwin binaries are linked with `-headerpad_max_install_names`, leaving >1 KB free) and ad-hoc re-signs with `codesign --force --sign -`. No `LC_LOAD_DYLIB` entries are edited, no transitive dylibs are touched, and no wrapper binaries or sidecar files are created.

All real-Nix checks run under Seatbelt (`sandbox-exec`) blocking both `file-read*` and `process-exec*` on `/nix/store`.

## Running the Experiment

```bash
./run_all.sh
```

Or run each harness individually:

```bash
./synthetic/run_synthetic.sh   # Runs Probes 4A-4D with Xcode Command Line Tools only
./real-nix/run_real_nix.sh     # Runs Probe 4D on real copied Nix jq and bash closures
```

## Observed Results

Measured on **macOS 27.2.1** (`Darwin 27.2.0`, Apple Silicon `arm64`, `Nix 2.31.6`):

| Probe / Test Case | Outcome | Observed Detail |
|---|---|---|
| **4A:** Strip `LC_LOAD_DYLINKER` (`PT_INTERP -> PT_NULL` analog) | **BLOCKED** (`exit=137`) | XNU immediately terminated the binary with `Killed: 9`; `arm64` macOS does not permit bypassing `/usr/lib/dyld`. |
| **4B:** `mprotect(__TEXT, RWX)` and `mprotect(__TEXT, RW)` | **BLOCKED** (`EACCES`) | Both returned `rc=-1 errno=13 (Permission denied)` under Apple Silicon W^X / code-signing enforcement—ruling out Linux `wrap-buddy`'s in-memory `_start` restoration. |
| **4C:** Non-self-modifying `LC_MAIN` trampoline hijack | **PASS** (`exit=0`) | Redirected `LC_MAIN.entryoff` (`0x840 -> 0x440`) through an injected ARM64 `B` trampoline to `main` cleanly after ad-hoc `codesign`. However, `dyld` loads `LC_LOAD_DYLIB` *before* `LC_MAIN`, so `LC_MAIN` hijacking alone cannot rescue missing `/nix/store` dylibs. |
| **4D (Synthetic):** 64-byte `LC_DYLD_ENVIRONMENT` injected into unmodified binary (orig store deleted) | **PASS** (`exit=0`) | `otool -L` still listed the deleted store path, yet `app` ran cleanly with exact `argv0` and exact `_NSGetExecutablePath()` (`.../bin/app`). |
| **4D (Real Nix):** Inject `LC_DYLD_ENVIRONMENT` into real `jq` (1,216B free pad) and `bash` (1,312B free pad) under `sandbox-exec` blocking `/nix/store` | **PASS** (`exit=0`) | Only the 2 top-level executables were patched (0 dylibs touched; `LC_LOAD_DYLIB` untouched); both ran with **`real_nix_store_loads=0`** in `DYLD_PRINT_LIBRARIES=1`. |
| **4D (SIP parent):** Launch injected `jq` from inside SIP `/bin/sh` under `sandbox-exec` | **PASS** (`exit=0`) | Returned `bypassed-cleanly`—unlike environment-variable `DYLD_LIBRARY_PATH`, `LC_DYLD_ENVIRONMENT` is embedded inside the target binary's Mach-O header and is not stripped by a SIP parent. |

## Takeaways

- **Literal Linux `wrap-buddy` is impossible on Apple Silicon `arm64`:** XNU forbids bypassing `dyld` (`LC_LOAD_DYLINKER`), and W^X / code signing blocks `mprotect`-based runtime `__TEXT` patching.
- **`LC_DYLD_ENVIRONMENT` injection is a surprisingly clean Mach-O counterpart:** It achieves `wrap-buddy`'s headline goal—relocating binaries without rewriting `LC_LOAD_DYLIB`, without wrapper executables, without sidecar files, with clean `argv[0]` and `_NSGetExecutablePath()`, and surviving SIP parent processes—by editing only top-level executables rather than every `.dylib` in a closure.
- **Caveats of `LC_DYLD_ENVIRONMENT`:** Still relies on a `.reloc-libs` symlink farm (risking soname filename collisions across versions), requires ~64 bytes of free Mach-O header padding (present in Nixpkgs binaries via `-headerpad_max_install_names`, not guaranteed in arbitrary third-party binaries), requires re-signing (breaking Developer ID signatures if present), and does not fix `#!` scripts or hardcoded data paths.
