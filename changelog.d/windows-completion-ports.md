Fixed

- **Windows: sync no longer halts at the first sealed `tx.head` segment.** A
  file can use the completion port of one thread only. A read from another
  thread, or of a table file opened for plain reads, failed and stopped sync,
  the block-index writer or a silent-payment scan. Such a read is now done
  directly. A new file that got the handle value of a closed one could also be
  taken for a file this thread had bound. Its read then never finished, and
  the node aborted after 120 seconds.
