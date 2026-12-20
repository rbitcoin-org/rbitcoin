Changed

- Make `RpcContext` and `run_rpc` require `mempool`, `peers`, `chain`, and `addrman` directly, drop dead `connections` and `initial_block_download` fallback fields, and extract `gbt_template_from_hub` for Esplora template assembly.
- Consolidate duplicated `rbitcoin-rpc` unit clusters and fixture-only tests into compact table-driven and multi-beat tests while keeping behavioral and mutant coverage intact.
