Fixed

- **Packed cursors land on the next record, and a full hash is the one that is XORed.** The next prevout, output, and P2TR key start after the bytes just read. A 20-byte or 32-byte payload is XORed. A spent fk and vin at the top of the field still pack.
