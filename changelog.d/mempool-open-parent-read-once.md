Changed

- **Opening a saved pool reads each confirmed parent's outputs once.** When the scripthash index is rebuilt at open, the prevouts of pool inputs without a stored scripthash were read from the store one output at a time, and each read walked every output of the parent. Many pool transactions spending one large fan-out cost the parent's output count once per input. Each parent is now read once for all its spent outputs. A prevout with no row still adds no hash, and any other read error still fails the open.
