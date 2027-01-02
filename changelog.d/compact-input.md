Added

- **A datadir records how it encodes `input`.** `meta` can carry a format byte, and a compact datadir stores parent edges in about 3.5 bytes each, not 8. No option creates one yet. Existing datadirs are unchanged.
