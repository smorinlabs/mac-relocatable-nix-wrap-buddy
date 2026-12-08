#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d /tmp/exp4-synthetic.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

echo "=== [Probe 4A] Strip LC_LOAD_DYLINKER (Mach-O analog of Linux PT_INTERP -> PT_NULL) ==="
clang -o "$WORK/hello_nodlink" -x c - <<'EOF'
#include <stdio.h>
int main(void) { puts("hello"); return 0; }
EOF
python3 "$ROOT/scripts/macho_patch.py" strip-dylinker "$WORK/hello_nodlink"
set +e
"$WORK/hello_nodlink" 2>&1
echo "strip_dylinker_exit=$?"
set -e

echo ""
echo "=== [Probe 4B] Attempt runtime __TEXT self-modification via mprotect (wrap-buddy's in-memory _start restore) ==="
clang -o "$WORK/test_wx" "$ROOT/synthetic/test_wx_selfmod.c"
"$WORK/test_wx"

echo ""
echo "=== [Probe 4C] Non-self-modifying LC_MAIN entryoff trampoline hijack on arm64 ==="
clang -Wl,-headerpad_max_install_names -o "$WORK/hello_trampoline" -x c - <<'EOF'
#include <stdio.h>
int main(void) { puts("reached-original-main-via-LC_MAIN-trampoline"); return 0; }
EOF
python3 "$ROOT/scripts/macho_patch.py" hijack-lc-main "$WORK/hello_trampoline"
"$WORK/hello_trampoline"

echo ""
echo "=== [Probe 4D] Mach-O LC_DYLD_ENVIRONMENT injection into unmodified binary (no LC_LOAD_DYLIB edits, no wrapper!) ==="
ORIG_STORE="$WORK/orig/nix/store"
LIB_HASH="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-libgreet-1.0"
APP_HASH="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-app-1.0"
mkdir -p "$ORIG_STORE/$LIB_HASH/lib" "$ORIG_STORE/$APP_HASH/bin"

clang -dynamiclib \
  -install_name "$ORIG_STORE/$LIB_HASH/lib/libgreet.dylib" \
  -o "$ORIG_STORE/$LIB_HASH/lib/libgreet.dylib" \
  "$ROOT/synthetic/libgreet.c"

clang -Wl,-headerpad_max_install_names \
  -o "$ORIG_STORE/$APP_HASH/bin/app" \
  "$ROOT/synthetic/app.c" \
  "$ORIG_STORE/$LIB_HASH/lib/libgreet.dylib"

mkdir -p "$WORK/moved/nix"
cp -R "$ORIG_STORE" "$WORK/moved/nix/store"
rm -rf "$WORK/orig"

mkdir -p "$WORK/moved/nix/store/.reloc-libs"
ln -s "../$LIB_HASH/lib/libgreet.dylib" "$WORK/moved/nix/store/.reloc-libs/libgreet.dylib"

python3 "$ROOT/scripts/macho_patch.py" inject-dyld-env \
  "$WORK/moved/nix/store/$APP_HASH/bin/app" \
  --env "DYLD_LIBRARY_PATH=@loader_path/../../.reloc-libs"

echo "--- otool -L (notice LC_LOAD_DYLIB still points at deleted orig store!) ---"
otool -L "$WORK/moved/nix/store/$APP_HASH/bin/app"
echo "--- run relocated binary directly (expect PASS with clean argv0 & ns_exe) ---"
"$WORK/moved/nix/store/$APP_HASH/bin/app"
