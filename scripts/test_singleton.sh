#!/usr/bin/env bash
# Smoke test: t=1 (singleton) keygen, sign, verify.
set -euo pipefail
BIN=${DKLS23CTL_BIN:-$(readlink -f "$(dirname "$0")/../target/debug/dkls23ctl")}
DIR=$(mktemp -d -t dkls23ctl-singleton.XXXXXX)
trap "rm -rf $DIR" EXIT
cd "$DIR"

echo "[+] keygen t=1 n=1"
PUBKEY=$("$BIN" keygen -t 1 -n 1 --peer-id alice --key-id k1 | grep -oP 'PUBKEY \K[0-9a-f]+')
echo "    pubkey=$PUBKEY"

echo "[+] sign 'hello'"
SIG=$("$BIN" sign --key-id k1 --peer-id alice --msg 'hello' | grep -oP 'SIGNATURE \K[0-9a-f]+')
echo "    sig=$SIG"

echo "[+] verify"
"$BIN" verify --key-id k1 --msg 'hello' --signature "$SIG"

echo "[+] tampered message must fail"
if "$BIN" verify --key-id k1 --msg 'tampered' --signature "$SIG" 2>/dev/null; then
  echo "FAIL: tampered message verified" >&2
  exit 1
fi
echo "    ok (rejected)"

echo "[+] OK"
