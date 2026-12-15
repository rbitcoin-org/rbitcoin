Added

- Seal `txstat` and `input` stems into zstd cold segments (`txstat.cold/`, `input.cold/`, schema 32) during IBD and tip-follow, rotating the active raw tail with zero body bytes copied at ~16 MiB and compressing frozen tails in the background so fresh-IBD peak setup disk stays close to steady-state run disk. Existing schema 22–31 datadirs with `>= 16 MiB` `txstat.body` or `input.body` migrate once on startup before rewriting `meta` to 32 and reclaiming legacy gen-0 bodies (temporarily requiring space for both legacy gen-0 bodies and newly sealed segments during the upgrade).
