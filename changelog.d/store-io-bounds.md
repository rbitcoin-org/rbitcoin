Fixed

- **A damaged store file is refused as corrupt.** A bad record or log
  length in `spent.delta/`, a `create.loc` overflow row that claims a huge
  size, and a cut or mismatched scripthash head or spill file could panic the
  node or make it allocate all memory (#2884).
- **An IO session is not stopped when its last read completes just as a wait
  for it times out.** The node reported `io_uring wait timeout` (#2884).
- **A read or write that a signal interrupts is retried,** and
  `gettxoutsetinfo` reads on after a read that returns less than it asked for
  (#2884).
- **Windows: a queued read at the end of a file returns 0 bytes,** as on the
  other systems, not an error (#2884).
