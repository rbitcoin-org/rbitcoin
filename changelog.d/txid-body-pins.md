Fixed

- **Txid sidefile tests pin the last id and a short `get`.**
  The last published id still resolves. A `get` whose first pread is short is unexpected EOF, not a zero id.
