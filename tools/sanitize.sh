#!/bin/sh
# Runs the C in native/ under the address and undefined-behaviour sanitizers.
# Usage: tools/sanitize.sh [sessions] [seed]. SAN_CC picks the compiler, for one that has the sanitizers.
set -e
cd "$(dirname "$0")/.."
cc=${SAN_CC:-gcc}
mkdir -p build
for name in io dtls crypt; do
    $cc -std=gnu11 -Wall -Wextra -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all \
        "tools/fuzz_$name.c" -o "build/fuzz_$name" -lssl -lcrypto
done
build/fuzz_crypt
build/fuzz_io "${2:-1}"
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=soup -keyout build/fuzz.key -out build/fuzz.pem 2>/dev/null
build/fuzz_dtls "${1:-2000}" "${2:-1}" build/fuzz.pem build/fuzz.key
