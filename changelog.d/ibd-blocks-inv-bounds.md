Security

- **Bound IBD `BlocksInv` fan-out, lock lookups, and heavy-frame decode concurrency.** `relay_blocks_inv` now deduplicates and caps block hashes at 128 per `inv`, `PeerEvent::BlocksInv` checks RAM-only `published_height_of_hash` instead of disk-backed `height_of_hash` under the shared coordinator lock, and `IbdReadCtx::on_heavy` bounds concurrent heavy decode tasks per peer (tracked on the reader and aborted on drop) while keeping solicited `headers` replies exempt.
