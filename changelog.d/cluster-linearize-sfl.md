Changed

- **Clusters are linearized as Core v31 does.** The mempool now runs Core's
  spanning-forest linearization under Core's cost budget instead of an
  ancestor-set search. A cluster whose best chunk joins overlapping ancestor
  sets used to get a lower chunk feerate than Core; block templates,
  `getmempoolcluster`, `getmempoolfeeratediagram`, fee estimates and eviction
  now see Core's chunks for it (#927).
