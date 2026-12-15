Fixed

- **Silent-payment omit-warning tests pin the no-tip block count.**
  Caught-up cases already pass a tip. The new assert fails when `next - ph - 1` changes.
