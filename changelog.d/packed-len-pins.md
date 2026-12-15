Fixed

- **Packed-length tests pin output estimates and input bounds.**
  A capacity compare stays above the encoded input when an addend changes. The new totals fail when `packed_outs_est` or `seqsigwit_input_len_upper` changes, and a legacy null prevout or a four-byte sequence no longer decodes as before.
