# mac-relocatable-nix-wrap-buddy

**Outcome:** Literal Linux `wrap-buddy` is blocked by Apple Silicon (`arm64`) macOS security enforcement: removing `LC_LOAD_DYLINKER` causes immediate kernel termination (`SIGKILL`, `exit=137`), and calling `mprotect` to make signed `__TEXT` code pages writable fails with `EACCES` (`errno=13`). However, a Mach-O-native alternative succeeds on unmodified real Nix binaries: injecting a 64-byte `LC_DYLD_ENVIRONMENT` load command (`DYLD_LIBRARY_PATH=@loader_path/../../.reloc-libs`) into Nix's existing Mach-O header padding relocates real `jq` and `bash` under a kernel sandbox blocking `/nix/store` with zero `LC_LOAD_DYLIB` edits, zero wrapper binaries, exact `_NSGetExecutablePath()` and `argv[0]`, and survival across SIP `/bin/sh` parent processes.

This repository is Experiment 4 of five in the [`smorinlabs/mac-relocatable-nix`](https://github.com/smorinlabs/mac-relocatable-nix) series, which tests whether Linux relocatable-Nix strategies work on macOS.

## Inspiration and Context

This experiment investigates how Mic92's Linux ELF binary patcher [`wrap-buddy`](https://github.com/Mic92/wrap-buddy)—analyzed by Farid Zakaria during TacoSprint 2026 in [*Hijacking ELF entry points for NixOS compatibility or WTF is wrap-buddy?*](https://fzakaria.com/2026/06/22/hijacking-elf-entry-points-for-nixos-compatibility-or-wtf-is-wrap-buddy)—translates to Mach-O binaries on Apple Silicon macOS.

On Linux ELF, `wrap-buddy` avoids editing fragile dynamic-linking tables with `patchelf` by performing three steps:

1. Converts `PT_INTERP` (the ELF dynamic-linker header) to `PT_NULL` so Linux boots the executable statically without invoking `ld.so`.
2. Overwrites `_start` (the entry-point code) with a 416-byte stub and saves the original entry bytes into a hidden sidecar file (`.binary.wrapbuddy`).
3. At runtime, makes `__TEXT` writable in memory, copies the original `_start` bytes back over the stub, synthesizes a `DT_RUNPATH` section, maps `ld.so`, rewrites `auxv` (the kernel auxiliary vector), and jumps into `ld.so`.

## How the Experiment Works

`scripts/macho_patch.py` and `synthetic/test_wx_selfmod.c` isolate each step of Linux `wrap-buddy` on `arm64` Mach-O and then test Mach-O's own header-level dynamic-environment mechanism:

- **Probe 4A (`strip-dylinker`):** Removes `LC_LOAD_DYLINKER` (the Mach-O counterpart to ELF `PT_INTERP`) and ad-hoc re-signs the executable to test whether XNU (the macOS kernel) allows bypassing `/usr/lib/dyld`.
- **Probe 4B (`test_wx_selfmod.c`):** Calls `mprotect` (the POSIX memory-protection syscall) on the process's own signed `__TEXT` code page with `PROT_READ | PROT_WRITE | PROT_EXEC` and with `PROT_READ | PROT_WRITE` to test whether runtime `_start` byte restoration is permitted.
- **Probe 4C (`hijack-lc-main`):** Modifies `LC_MAIN` (the Mach-O entry-point load command) so its `entryoff` field points to a 3-instruction ARM64 trampoline (`NOP; NOP; B <orig_main>`) placed in zero-filled `__TEXT` header padding, avoiding runtime self-modification.
- **Probe 4D (`inject-dyld-env`):** Appends a 64-byte `LC_DYLD_ENVIRONMENT` (load command `0x27`, read by `dyld` before loading shared libraries) containing `DYLD_LIBRARY_PATH=@loader_path/../../.reloc-libs` into the binary's existing free Mach-O header padding, updates `ncmds` and `sizeofcmds`, and re-signs ad-hoc with `codesign --force --sign -`.

The Mach-O header layout below shows why Probe 4D fits in real Nixpkgs Darwin binaries without shifting any code or data segments.

```text
+-------------------------------------------------------+ offset 0x000
| mach_header_64 (32 bytes; ncmds += 1, sizeofcmds +=64)|
+-------------------------------------------------------+ offset 0x020
| Existing load commands (LC_LOAD_DYLIB left untouched) |
+-------------------------------------------------------+ offset 0x020 + sizeofcmds
| [Injected] LC_DYLD_ENVIRONMENT (64 bytes, ~5% of pad) |
|   "DYLD_LIBRARY_PATH=@loader_path/../../.reloc-libs"  |
+-------------------------------------------------------+
| Remaining zero padding (1,152 B in jq; 1,248 B bash)  |
+-------------------------------------------------------+ first_sec_off (__TEXT,__text)
```

Reading: Nixpkgs links macOS binaries with `-headerpad_max_install_names`, leaving 1,216 bytes of free header padding in `jq` and 1,312 bytes in `bash`; the 64-byte `LC_DYLD_ENVIRONMENT` command uses about 5 percent of that space and requires zero edits to `LC_LOAD_DYLIB` or to any `.dylib` in the closure.

## Prerequisites and Verification

The experiment includes two test harnesses:

- **Synthetic & Mach-O probes (`synthetic/run_synthetic.sh`):** Requires only macOS Xcode Command Line Tools (`clang`, `otool`, `codesign`, and `python3`). Runs Probes 4A through 4D against freshly compiled `arm64` binaries.
- **Real Nix closure fixture (`real-nix/run_real_nix.sh`):** Additionally requires Nix and existing `jq` and `bash-interactive` packages in `/nix/store`. Runs Probe 4D on copied `jq` and `bash` executables under `sandbox-exec` (the macOS Seatbelt sandbox CLI) denying both `file-read*` and `process-exec*` on `/nix/store`, and verifies zero `/nix/store` loads via `DYLD_PRINT_LIBRARIES=1`.

Run both harnesses with one command, or run either harness individually:

```bash
./run_all.sh
./synthetic/run_synthetic.sh
./real-nix/run_real_nix.sh
```

How success is observed: the command exits with status `0`, Probe 4A terminates with `strip_dylinker_exit=137`, Probe 4B prints `errno=13 (Permission denied)`, Probe 4C prints `reached-original-main-via-LC_MAIN-trampoline`, Probe 4D prints `real_nix_store_loads=0` while `otool -L` still lists `/nix/store/...`, and the SIP `/bin/sh` parent check prints `from_sip_bin_sh=bypassed-cleanly`.

## Observed Results

All measurements below were observed on **macOS 27.2.1** (`Darwin 27.2.0`, Apple Silicon `arm64`, System Integrity Protection enabled, `Nix 2.31.6`). The table compares each Linux `wrap-buddy` step against the Mach-O `LC_DYLD_ENVIRONMENT` alternative.

| Probe or test case | Expected | Observed outcome | Key evidence |
|---|---|---|---|
| **4A:** Remove `LC_LOAD_DYLINKER` (Mach-O analog of `PT_INTERP -> PT_NULL`) | Blocked | Blocked (`exit=137`) | XNU immediately terminated the binary with `SIGKILL` (`Killed: 9`); `arm64` macOS refuses to launch user Mach-O binaries without `/usr/lib/dyld`. |
| **4B:** `mprotect(__TEXT, RWX)` and `mprotect(__TEXT, RW)` | Blocked | Blocked (`EACCES`) | Both calls returned `rc=-1 errno=13 (Permission denied)` under Apple Silicon W^X and code-signing enforcement. |
| **4C:** Non-self-modifying `LC_MAIN` trampoline hijack | Pass | Pass (`exit=0`) | Redirected `LC_MAIN.entryoff` (`0x840` to `0x440`) through an ARM64 branch trampoline into `main`. However, `dyld` resolves `LC_LOAD_DYLIB` before `LC_MAIN` executes, so `LC_MAIN` hijacking alone cannot rescue missing store libraries. |
| **4D (Synthetic):** Inject 64-byte `LC_DYLD_ENVIRONMENT` into unmodified binary after deleting original store | Pass | Pass (`exit=0`) | `otool -L` still referenced the deleted original store, yet `app` ran with exact `argv0` and exact `_NSGetExecutablePath()` (`.../bin/app`). |
| **4D (Real Nix):** Inject 64-byte `LC_DYLD_ENVIRONMENT` into real `jq` and `bash` under `sandbox-exec` blocking `/nix/store` | Pass | Pass (`exit=0`) | Only the 2 top-level executables were edited (0 of 42 `.dylib` files touched; `LC_LOAD_DYLIB` untouched); both ran with `real_nix_store_loads=0`. |
| **4D (SIP parent):** Invoke injected `jq` from inside SIP-protected `/bin/sh` under `sandbox-exec` | Pass | Pass (`exit=0`) | Printed `from_sip_bin_sh=bypassed-cleanly` because `dyld` reads `LC_DYLD_ENVIRONMENT` from the target binary header rather than from the parent process environment. |

Reading: Apple Silicon blocks literal Linux `wrap-buddy` at two kernel boundaries (`LC_LOAD_DYLINKER` and `__TEXT` W^X), whereas `LC_DYLD_ENVIRONMENT` achieves `wrap-buddy`'s practical goal (zero `LC_LOAD_DYLIB` edits, zero wrappers, clean process identity, and SIP-parent survival) natively in Mach-O.

## Trade-Offs and Limits

- **Flat symlink farm collisions:** In the tested configuration, `LC_DYLD_ENVIRONMENT` points to a shared `.reloc-libs` symlink farm (57 `.dylib` entries in the `jq` and `bash` closure), which risks filename collisions if two packages require different versions of the same library basename. An alternative is listing colon-separated per-dependency `@loader_path/../../<hash>-dep/lib` entries inside `LC_DYLD_ENVIRONMENT`, though that loses the simplicity advantage over Experiment 1's native `@loader_path` rewriting.
- **Header padding requirement:** Injecting `LC_DYLD_ENVIRONMENT` requires about 64 bytes of free Mach-O header padding. Nixpkgs Darwin binaries include over 1 KB of padding via `-headerpad_max_install_names`, but arbitrary third-party precompiled binaries may not.
- **Hardened Runtime and scripts:** Modifying the Mach-O header invalidates Developer ID signatures (requiring ad-hoc re-signing), and `LC_DYLD_ENVIRONMENT` does not relocate `#!` scripts or hardcoded `/nix/store` data strings.
