#!/usr/bin/env bash
# Contract: Core bitcoin-cli argv (-datadir=, -rpcport, …) reaches rbitcoin-cli
# as --datadir. Does not invoke a node.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WRAP="$ROOT/scripts/lightning/bitcoin-cli"
PASS=0
FAIL=0
source "$ROOT/scripts/contract-assert.sh"


stub="$(mktemp)"
trap 'rm -f "$stub" "$stub.out"' EXIT
cat >"$stub" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" >"${0}.out"
exit 0
STUB
chmod +x "$stub"

out="$(RBITCOIN_CLI="$stub" "$WRAP" -datadir=/tmp/rbtc-ln-datadir getblockchaininfo)" || true
assert_ok "wrapper exists and is executable" test -x "$WRAP"
assert_ok "forwards getblockchaininfo" grep -qx "getblockchaininfo" "$stub.out"
assert_ok "maps -datadir= to --datadir" grep -qx -- "--datadir" "$stub.out"
assert_ok "datadir path follows --datadir" grep -qx "/tmp/rbtc-ln-datadir" "$stub.out"

RBITCOIN_CLI="$stub" "$WRAP" --datadir /tmp/other -rpcport=8332 -rpcconnect=127.0.0.1 estimatesmartfee 6 >/dev/null
assert_ok "forwards estimatesmartfee" grep -qx "estimatesmartfee" "$stub.out"
assert_ok "forwards conf target" grep -qx "6" "$stub.out"
assert_ok "drops -rpcport" bash -c '! grep -q rpcport "$1"' _ "$stub.out"
assert_ok "drops -rpcconnect" bash -c '! grep -q rpcconnect "$1"' _ "$stub.out"

# Core Lightning passes its network on every call. The socket is already one
# network's, and rbitcoin-cli has no such switch.
for net in -regtest -signet -testnet -testnet4 -chain=regtest; do
  RBITCOIN_CLI="$stub" "$WRAP" "$net" -datadir=/tmp/ln getblockcount >/dev/null
  assert_ok "drops $net" test "$(paste -sd' ' "$stub.out")" = "--datadir /tmp/ln --rpc-socket /tmp/ln/rpc.sock getblockcount"
done

# Without a socket path, rbitcoin-cli tries mainnet's TCP port until the node
# has made its socket, so -rpcwait would reach another node or none.
RBITCOIN_CLI="$stub" "$WRAP" -datadir=/tmp/ln/ -rpcwait getblockcount >/dev/null
assert_ok "names the socket" test "$(paste -sd' ' "$stub.out")" = \
  "--datadir /tmp/ln/ --rpc-socket /tmp/ln/rpc.sock -rpcwait getblockcount"

# rbitcoin-cli takes these as Core spells them.
RBITCOIN_CLI="$stub" "$WRAP" -datadir=/tmp/ln -rpcwait -rpcwaittimeout=5 \
  -rpcclienttimeout=60 -named getblock blockhash=00 verbosity=0 >/dev/null
assert_ok "keeps -rpcwait, the timeouts and -named" test "$(paste -sd' ' "$stub.out")" = \
  "--datadir /tmp/ln --rpc-socket /tmp/ln/rpc.sock -rpcwait -rpcwaittimeout=5 -rpcclienttimeout=60 -named getblock blockhash=00 verbosity=0"
RBITCOIN_CLI="$stub" "$WRAP" -datadir=/tmp/ln -rpcwaittimeout 5 -rpcclienttimeout 60 getblockcount >/dev/null
assert_ok "keeps the timeouts' separate values" test "$(paste -sd' ' "$stub.out")" = \
  "--datadir /tmp/ln --rpc-socket /tmp/ln/rpc.sock -rpcwaittimeout 5 -rpcclienttimeout 60 getblockcount"
RBITCOIN_CLI="$stub" "$WRAP" -datadir=/tmp/ln echo -- -regtest >/dev/null
assert_ok "keeps what follows --" test "$(paste -sd' ' "$stub.out")" = \
  "--datadir /tmp/ln --rpc-socket /tmp/ln/rpc.sock echo -- -regtest"

if [[ "$FAIL" -ne 0 ]]; then
  echo "bitcoin-cli.test.sh: $PASS passed, $FAIL failed"
  exit 1
fi
echo "bitcoin-cli.test.sh: $PASS passed"
