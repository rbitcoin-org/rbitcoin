# Waystone on regtest

These **provisional local rules** fill gaps in the [Waystone proposal](https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789).
They may change incompatibly. Use only disposable regtest funds. No wallet
or signing implementation ships with the node. The test signer uses public
test data. Never use its keys or nonce generation for real signatures.

## Keys and signatures

The prefix is a bit set. Read components in table order, with no length
fields. Exactly 01, 02, 03, 05, 06 and 07 are defined (hex). Reject all
other prefixes, including standalone secp256k1, and wrong lengths. A key
has one prefix. Its signature has none.

| Bit | Algorithm | Public key bytes | Signature bytes |
|---|---|---:|---:|
| 04 | BIP 340 secp256k1 | 32 | 64 |
| 02 | P-521 Schnorr | 66 | 131 |
| 01 | [BIP 363 SHRINCS](https://github.com/bitcoin/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363.md) | 48 | determined by the indicator byte, at most 5,777 |

Every selected component must verify. Start with the 32-byte signature
digest. Each component signs that digest followed by the exact signature
bytes of all preceding components. Thus SHRINCS binds the P-521 signature
even if a second valid P-521 signature for the same message exists. Use
the ASCII context `Waystone` for SHRINCS. A stateful index occupies
`ceil(min(depth, 32) / 8)` bytes. The largest body is 5,972 bytes.

### P-521 Schnorr

Integers are big endian. Lift the 66-byte x coordinate of the public key
to the even-y point P on secp521r1. Reject x outside the field and
non-points. To encode r (the x coordinate of R) and s, combine their top
bits into one byte `2 * (r >> 520) + (s >> 520)`. Append the low 65 bytes
of r and then the low 65 bytes of s. Reject a first byte above 3, r at or
above the field prime, or s at or above the group order.

Let t be SHA512 of the ASCII string `Waystone/P521/challenge`. Interpret
SHA512(t || t || r || x(P) || message) as an unsigned integer e, with both
coordinates expanded to 66 bytes. Accept only if sG − eP is finite, has
even y and has x coordinate r. This is a local experiment with a custom
encoding and transcript. It has no security review or interoperability
guarantee.

## Reproduction

Check out [SHRINCS/shrincs-bip at c0cccc6](https://github.com/SHRINCS/shrincs-bip/tree/c0cccc61c02ab0973f7e33aa88db2a12091b5439)
and install Python cryptography 46.0.5. From the repository root run

```sh
cd crates/rbitcoin-consensus/tests/fixtures/waystone
PYTHONPATH=/path/to/shrincs-bip python3 generate.py | cmp - vectors.json
```

The Python signer uses OpenSSL for curve operations, the upstream Python
SHRINCS implementation and independent transaction serialization and
signature hashes. It calls no rbitcoin code. The fixtures exercise both
SHRINCS paths, every combination, all seven hash types, code separators,
annexes and a Merkle sibling. They check consistency with these choices.
They do not establish agreement with any future Waystone specification.
