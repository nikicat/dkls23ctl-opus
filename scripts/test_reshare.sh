#!/usr/bin/env bash
# Reshare paths:
#   1. (1,1) → (2,3) singleton split
#   2. (2,3) → (3,3) quorum_change
#   3. (3,3) → (3,3) refresh
set -euo pipefail
BIN=${DKLS23CTL_BIN:-$(readlink -f ./target/debug/dkls23ctl)}
DIR=$(mktemp -d -t dkls23ctl-reshare.XXXXXX)
trap "rm -rf $DIR" EXIT
cd "$DIR"

KEY=rs1
PEERS=(alice bob carol)

echo "[+] keygen (1,1) for alice"
PUB1=$("$BIN" keygen -t 1 -n 1 --peer-id alice --key-id "$KEY" | grep -oP 'PUBKEY \K[0-9a-f]+')
echo "    pubkey=$PUB1"

echo "[+] reshare (1,1) → (2,3)"
PIDS=()
for p in "${PEERS[@]}"; do
  "$BIN" reshare --key-id "$KEY" --peer-id "$p" -t 2 -n 3 > "r1_$p.log" 2>&1 &
  PIDS+=($!)
  sleep 0.5
done
for pid in "${PIDS[@]}"; do wait "$pid"; done

for p in "${PEERS[@]}"; do
  pk=$(grep -oP 'PUBKEY \K[0-9a-f]+' "r1_$p.log" | head -1)
  if [[ "$pk" != "$PUB1" ]]; then
    echo "FAIL: pubkey changed during singleton split for $p" >&2
    cat "r1_$p.log"
    exit 1
  fi
done
echo "    ok pubkey preserved"

echo "[+] sign 2-of-3"
PIDS=()
for p in alice bob; do
  "$BIN" sign --key-id "$KEY" --peer-id "$p" --msg 'after split' > "s1_$p.log" 2>&1 &
  PIDS+=($!)
  sleep 0.5
done
for pid in "${PIDS[@]}"; do wait "$pid"; done
SIG=$(grep -oP 'SIGNATURE \K[0-9a-f]+' s1_alice.log | head -1)
"$BIN" verify --key-id "$KEY" --msg 'after split' --signature "$SIG"
echo "    ok"

echo "[+] reshare (2,3) → (3,3)"
PIDS=()
for p in "${PEERS[@]}"; do
  "$BIN" reshare --key-id "$KEY" --peer-id "$p" -t 3 -n 3 > "r2_$p.log" 2>&1 &
  PIDS+=($!)
  sleep 0.5
done
for pid in "${PIDS[@]}"; do wait "$pid"; done
for p in "${PEERS[@]}"; do
  pk=$(grep -oP 'PUBKEY \K[0-9a-f]+' "r2_$p.log" | head -1)
  if [[ "$pk" != "$PUB1" ]]; then
    echo "FAIL: pubkey changed during quorum_change for $p" >&2
    cat "r2_$p.log"
    exit 1
  fi
done
echo "    ok pubkey preserved"

echo "[+] sign 3-of-3"
PIDS=()
for p in "${PEERS[@]}"; do
  "$BIN" sign --key-id "$KEY" --peer-id "$p" --msg 'after qc' > "s2_$p.log" 2>&1 &
  PIDS+=($!)
  sleep 0.5
done
for pid in "${PIDS[@]}"; do wait "$pid"; done
SIG=$(grep -oP 'SIGNATURE \K[0-9a-f]+' s2_alice.log | head -1)
"$BIN" verify --key-id "$KEY" --msg 'after qc' --signature "$SIG"
echo "    ok"

echo "[+] reshare (3,3) → (3,3) refresh"
PIDS=()
for p in "${PEERS[@]}"; do
  "$BIN" reshare --key-id "$KEY" --peer-id "$p" -t 3 -n 3 > "r3_$p.log" 2>&1 &
  PIDS+=($!)
  sleep 0.5
done
for pid in "${PIDS[@]}"; do wait "$pid"; done
for p in "${PEERS[@]}"; do
  pk=$(grep -oP 'PUBKEY \K[0-9a-f]+' "r3_$p.log" | head -1)
  if [[ "$pk" != "$PUB1" ]]; then
    echo "FAIL: pubkey changed during refresh for $p" >&2
    exit 1
  fi
done
echo "    ok pubkey preserved"

echo "[+] OK"
