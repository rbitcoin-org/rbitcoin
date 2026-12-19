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

## Opt-in deployment

Start a fresh regtest node with `--test-activation-height waystone@104`
or put `test_activation_height=waystone@104` in its configuration. Replace
104 with the first height to enforce. If overriding SegWit too, set it
to activate at or before Waystone. The node rejects the opposite order.
Use identical settings on every node.
Other networks refuse this setting. There is no default deployment and
the old `p2mr@H` setting fails at startup. Do not reuse a SHRINCSnet chain
or change activation for already connected blocks.

`getdeploymentinfo` shows `waystone` only when configured. Its active
flag refers to the next block, as does mempool admission. At activation,
on reorg and when restoring an active pool, the node checks affected live
spends again and removes invalid transactions with their descendants.
Batch confirmation removes confirmed parents before checking their children.
During a branch switch or rollback the check waits until the node has
tried to readmit disconnected transactions on the final tip.
The local mining pool gets the same checks under `--blocks-only`.

If the Waystone check fails to purge confirmed transactions, the node
retries the purge before selecting transactions for mining. While the
purge is pending, the miner selects no mempool transactions.

During eviction, the node treats an unreadable confirmed output as a
missing input. It removes the spend and its descendants without retrying
the check. Once the output is readable again, resubmit any valid
transactions, parents first.

The existing [trusted-peer exception](../COMPAT.md) still applies to marked
script failures. Local mining excludes them. Leave `--trust-peer` off to
test strict validation.
Opted-in nodes verify scripts at connection even for a matching mempool
wtxid. Before activation, native v2 follows unknown witness rules.

## Script rules

The node applies these experimental rules to **native v2, 32-byte
programs only**. There is no key path. Use the [BIP 360](https://github.com/bitcoin/bips/blob/01b72c1d9261c9c8fef2708387824180c217ee4f/bip-0360.mediawiki)
commitment. After removing any BIP 341 annex, the last two witness items
are the script and control block. The control byte is the even leaf version
OR 1, followed by up to 128 siblings of 32 bytes each. Verify the TapLeaf
and TapBranch root before dispatch. Only leaf 0xc2 (control byte 0xc3)
executes. Other versions, including 0xc0, succeed after proof verification.
Never put funds behind such a leaf expecting the script to run.

Leaf 0xc2 follows BIP 342 with these changes.

- CHECKSIG, CHECKSIGVERIFY and CHECKSIGADD use the prefixed keys above.
  Reject a malformed prefix or length even for an empty signature. An
  empty signature contributes false and costs nothing. A nonempty
  signature ends with one mandatory hash-type byte, including 00 for
  DEFAULT. The other permitted values are 01, 02, 03, 81, 82 and 83
  (hex). Compute the BIP 341 script-path digest with BIP 342 extension,
  using the key prefix as key version. Any invalid nonempty check aborts.
- Initial witness arguments may hold up to 5,973 bytes. Script pushes
  still stop at 520, even in skipped code. Larger arguments may be
  moved, dropped, hashed or consumed. An executed operation that would
  copy one fails. OP_IFDUP checks the 520-byte limit before reading the
  value, even when it is false. The BIP 342 OP_SUCCESS scan still precedes
  stack checks.
- Start with 50 plus serialized witness size. Before verification subtract
  50 for secp256k1, 200 for P-521, 75 for stateful SHRINCS and 750 for
  stateless SHRINCS, adding the selected costs. A negative balance fails.
  These provisional costs have no production calibration.

Ordinary Taproot retains BIP 342, including its upgradeable key behavior.
The consensus harness accepts `WAYSTONE` together with `WITNESS` and
`P2SH` for direct script comparisons. To reproduce the two P-521 budget
boundaries and mixed 2-of-2 fixture, run the reproduction command with
`generate.py --script` and compare with `script.json`.
