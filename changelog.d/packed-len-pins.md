Fixed

- **Packed-length tests pin output estimates and input bounds.**
  A capacity compare stays above the encoded input when an addend changes. The new asserts fail when `packed_outs_est` or `seqsigwit_input_len_upper` changes, or when a legacy null prevout or a four-byte sequence decodes differently.
