Fixed

- **A short scripthash undo tail is absence.** `read_undo` returns none when the body is one byte short of a record.
