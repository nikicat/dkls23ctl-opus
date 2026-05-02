#!/usr/bin/env bash
# 2-of-3 threshold keygen + sign + verify, plus tamper check.
set -euo pipefail
BIN=${DKLS23CTL_BIN:-$(readlink -f ./target/debug/dkls23ctl)}
T=${T:-2}
N=${N:-3}
DIR=$(mktemp -d -t dkls23ctl-threshold.XXXXXX)
trap "rm -rf $DIR" EXIT
cd "$DIR"

PEERS=(alice bob carol dave eve frank gina henry isla)
PEERS=("${PEERS[@]:0:$N}")
KEY=tts1
MSG='hello threshold world'

echo "[+] keygen t=$T n=$N peers=${PEERS[*]}"
PIDS=()
for p in "${PEERS[@]}"; do
  "$BIN" keygen -t "$T" -n "$N" --peer-id "$p" --key-id "$KEY" > "kg_$p.log" 2>&1 &
  PIDS+=($!)
  sleep 0.5
done
for pid in "${PIDS[@]}"; do wait "$pid"; done

PUBKEY=$(grep -oP 'PUBKEY \K[0-9a-f]+' "kg_${PEERS[0]}.log" | head -1)
echo "    pubkey=$PUBKEY"
for p in "${PEERS[@]}"; do
  pk=$(grep -oP 'PUBKEY \K[0-9a-f]+' "kg_$p.log" | head -1)
  if [[ "$pk" != "$PUBKEY" ]]; then
    echo "FAIL: peer $p has divergent pubkey" >&2
    exit 1
  fi
done
echo "    all peers agree"

echo "[+] sign with first $T peers"
SIG_PIDS=()
SIGNERS=("${PEERS[@]:0:$T}")
for p in "${SIGNERS[@]}"; do
  "$BIN" sign --key-id "$KEY" --peer-id "$p" --msg "$MSG" > "sg_$p.log" 2>&1 &
  SIG_PIDS+=($!)
  sleep 0.5
done
for pid in "${SIG_PIDS[@]}"; do wait "$pid"; done

SIG=$(grep -oP 'SIGNATURE \K[0-9a-f]+' "sg_${SIGNERS[0]}.log" | head -1)
echo "    sig=$SIG"
for p in "${SIGNERS[@]}"; do
  s=$(grep -oP 'SIGNATURE \K[0-9a-f]+' "sg_$p.log" | head -1)
  if [[ "$s" != "$SIG" ]]; then
    echo "FAIL: peer $p produced different signature: $s" >&2
    exit 1
  fi
done
echo "    all signers agree"

echo "[+] verify"
"$BIN" verify --key-id "$KEY" --msg "$MSG" --signature "$SIG"

echo "[+] tampered message must fail"
if "$BIN" verify --key-id "$KEY" --msg 'TAMPER' --signature "$SIG" 2>/dev/null; then
  echo "FAIL: tampered message verified" >&2
  exit 1
fi
echo "    ok (rejected)"

echo "[+] pubkey command"
PK_OUT=$("$BIN" pubkey --key-id "$KEY")
if [[ "$PK_OUT" != "$PUBKEY" ]]; then
  echo "FAIL: pubkey command returned $PK_OUT" >&2
  exit 1
fi
echo "    ok"

echo "[+] OK"
