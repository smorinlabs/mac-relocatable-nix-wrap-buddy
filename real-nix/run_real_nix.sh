#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d /tmp/exp4-real-nix.XXXXXX)"
trap 'chmod -R u+w "$WORK" 2>/dev/null || true; rm -rf "$WORK"' EXIT

JQ_BIN="${JQ_BIN:-$(ls -d /nix/store/*-jq-*-bin | head -n 1)}"
BASH_PKG="${BASH_PKG:-$(for d in /nix/store/*-bash-interactive-*; do [[ -x "$d/bin/bash" ]] && { echo "$d"; break; }; done)}"
SANDBOX_PROFILE='(version 1)(allow default)(deny file-read* (subpath "/nix/store"))(deny process-exec* (subpath "/nix/store"))'

RELOC_STORE="$WORK/moved/nix/store"
FARM="$RELOC_STORE/.reloc-libs"
mkdir -p "$RELOC_STORE" "$FARM"

for p in $(nix-store -qR "$JQ_BIN" "$BASH_PKG"); do
  base="$(basename "$p")"
  [[ ! -e "$RELOC_STORE/$base" ]] && cp -R "$p" "$RELOC_STORE/$base"
done
chmod -R u+w "$RELOC_STORE"

# Build relative symlink farm
python3 - "$RELOC_STORE" "$FARM" <<'EOF'
import os, sys
from pathlib import Path
store, farm = Path(sys.argv[1]), Path(sys.argv[2])
n = 0
for r, _, files in os.walk(store):
    rp = Path(r)
    if rp == farm or farm in rp.parents: continue
    for fn in sorted(files):
        if fn.endswith(".dylib"):
            dst = farm / fn
            if not dst.exists() and not dst.is_symlink():
                dst.symlink_to(os.path.relpath(rp / fn, farm))
                n += 1
print(f"[farm] linked {n} .dylib entries into .reloc-libs")
EOF

JQ_BASE="$(basename "$JQ_BIN")"
BASH_BASE="$(basename "$BASH_PKG")"
JQ_RELOC="$RELOC_STORE/$JQ_BASE/bin/jq"
BASH_RELOC="$RELOC_STORE/$BASH_BASE/bin/bash"

echo "=== [Real Nix 1] Inject LC_DYLD_ENVIRONMENT into real Nix jq and bash (zero LC_LOAD_DYLIB edits!) ==="
python3 "$ROOT/scripts/macho_patch.py" inject-dyld-env "$JQ_RELOC" --env "DYLD_LIBRARY_PATH=@loader_path/../../.reloc-libs"
python3 "$ROOT/scripts/macho_patch.py" inject-dyld-env "$BASH_RELOC" --env "DYLD_LIBRARY_PATH=@loader_path/../../.reloc-libs"

echo ""
echo "=== [Real Nix 2] Verify jq's LC_LOAD_DYLIB STILL references /nix/store/... ==="
otool -L "$JQ_RELOC"

echo ""
echo "=== [Real Nix 3] Run injected jq under sandbox blocking /nix/store reads & execs (expect PASS) ==="
OUT_JQ=$(echo '{"ok":"lc-dyld-env-jq"}' | sandbox-exec -p "$SANDBOX_PROFILE" env DYLD_PRINT_LIBRARIES=1 "$JQ_RELOC" -r .ok 2>"$WORK/dyld-jq.log")
echo "jq_output=$OUT_JQ"
grep -vE '/usr/lib/|/System/' "$WORK/dyld-jq.log"
NIX_HITS=$(grep -c ' /nix/store/' "$WORK/dyld-jq.log" || true)
echo "real_nix_store_loads=$NIX_HITS"
test "$OUT_JQ" = "lc-dyld-env-jq"
test "$NIX_HITS" -eq 0

echo ""
echo "=== [Real Nix 4] Run injected bash under sandbox blocking /nix/store reads & execs (expect PASS) ==="
OUT_BASH=$(sandbox-exec -p "$SANDBOX_PROFILE" "$BASH_RELOC" -c 'echo "bash-$BASH_VERSION"')
echo "bash_output=$OUT_BASH"

echo ""
echo "=== [Real Nix 5] Run injected jq from INSIDE SIP /bin/sh (proves LC_DYLD_ENVIRONMENT survives SIP parent!) ==="
OUT_SIP=$(sandbox-exec -p "$SANDBOX_PROFILE" /bin/sh -c "printf '{\"sip\":\"bypassed-cleanly\"}' | \"$JQ_RELOC\" -r .sip")
echo "from_sip_bin_sh=$OUT_SIP"
test "$OUT_SIP" = "bypassed-cleanly"
