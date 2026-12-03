Fixed

- **Concurrent net tests no longer split the decode budget.** Test fixtures
  acquire all decode permits in one request, preventing a deadlock that could
  stall compact-block, getdata, and ping-timeout tests.
