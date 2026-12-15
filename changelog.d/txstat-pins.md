Fixed

- **Txstat tests pin the blob ceiling, the overflow record checks, the header pad, and the open count.**
  `header_blob_roundtrip` and `leftover_txfixed_body_unlinked_on_open` already enter those paths. The new asserts fail when the ceiling, the record bounds, the pad length, or the count arithmetic change.
