Fixed

- **An 80-byte block payload still yields its header hash.** `block_hash_from_header` hashes a payload of exactly 80 bytes.
