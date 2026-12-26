Changed

- **Tapscript inputs no longer copy their witness to size the signature budget.**
  The BIP342 validation weight took the witness length by serializing the whole
  witness into a new buffer. It now reads `Witness::size()`, which gives the
  same length with no allocation. Validation results are unchanged.
