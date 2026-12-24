# Source this before running blood: `. tools/env.sh`
# Finds Blood, a Clang and an LLD. GNU ld cannot link Blood's test binaries.
_root=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE:-$0}")/.." && pwd)
export PATH="$_root/build/tc:$HOME/.blood/bin:$PATH"
if [ -z "$BLOOD_CC" ]; then
    for _c in "$(command -v clang 2>/dev/null)" "$HOME/.local/opt/clang-bpf/wrap/clang"; do
        [ -n "$_c" ] && [ -x "$_c" ] && export BLOOD_CC="$_c" && break
    done
fi
if ! command -v ld.lld >/dev/null 2>&1; then
    # Rust ships an LLD, which is enough.
    _lld=$(find "$HOME/.rustup/toolchains" -name rust-lld -type f 2>/dev/null | head -n 1)
    if [ -n "$_lld" ]; then
        mkdir -p "$_root/build/tc"
        printf '#!/bin/sh\nexec %s -flavor gnu "$@"\n' "$_lld" >"$_root/build/tc/ld.lld"
        chmod +x "$_root/build/tc/ld.lld"
    fi
fi
unset _root _c _lld
