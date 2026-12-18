Fixed

- **A full mempool evicts a cluster's last chunk, as Core does.** The
  worst-chunk index kept the chunk with the lowest whole-vbyte feerate,
  which picked an equal-feerate parent, or an earlier chunk whose rounded
  rate was lower, and evicting it removed every chunk after it too. The
  index now keeps each cluster's last chunk, so an equal-feerate chain
  loses only its tail (#1923).
- **A new tx evicted by its own size trim is refused as `mempool full`**,
  as in Core. Before, it stayed and the pool was left over `maxmempool`.
  A package fails the same way when the trim evicts any of its members,
  and the members already in are rolled back.
- **A restored conflict, a replacement, and a tx put back after a reorg
  are spared by their own trim.** The trim drops other chunks instead and
  removes the spared tx only when nothing else is left and the pool is
  still over the cap, so the pool always ends within `maxmempool`. A reorg
  trims once after every tx is back, so a low-feerate parent is still in
  when its CPFP child arrives.
