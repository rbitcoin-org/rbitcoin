Fixed

- The transaction whose admit grows the mempool's slot table is saved. A crash
  before the next shutdown could lose it and keep its children (#2887).
- The mempool minimum fee no longer drops at once when a pool that was full for
  hours gets room. Time spent full does not count as decay (#2887).
- A block template ranks a chunk whose prioritised fees add up past 64 bits by
  its feerate, not by the wrapped sum (#2887).
