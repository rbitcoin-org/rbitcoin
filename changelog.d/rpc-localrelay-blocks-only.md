Fixed

- **`getnetworkinfo.localrelay` is `false` only under `--blocks-only`.** Before,
  it reported the internal initial-sync relay gate (`MempoolHub::relay_enabled()`),
  so it stayed `false` during initial block download and caused clients such as
  Core Lightning to exit. It now matches Bitcoin Core while the initial-sync
  relay gate stays internal and `getmempoolinfo.relay_enabled` continues to
  report live relay readiness.
