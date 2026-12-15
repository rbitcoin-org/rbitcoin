Fixed

- **Encoding a scripthash undo record refuses a short buffer.** One byte under a record is an error. A longer buffer is what the encode writes.
