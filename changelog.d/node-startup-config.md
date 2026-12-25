Fixed

- **`--rpc-work-queue` and `--max-run-secs` accept no value that panics the
  node.** A queue past the limit is a start error, and a run cap past the
  clock's range means no cap (#2890).
- **`--trust-peer` with `--net-permission-bind` is refused as such.** The
  node stopped with an error about `--listen=0` that named neither the cause
  nor the fix (#2890).
- **`--connect fc00::1` without a port needs `--cjdns-reachable`**, like the
  form with a port. The NixOS module checks both forms (#2890).
- **A second node on a locked datadir no longer overwrites the running node's
  `run/health.addr`** (#2890).
- **A `--max-run-secs` run that ends before catch-up is done no longer starts
  the SV2 template provider or runs `--startup-notify`** (#2890).
- **Tor control replies with a `4xx` code, or an error of several lines, are
  read as one refusal** (#2890).
