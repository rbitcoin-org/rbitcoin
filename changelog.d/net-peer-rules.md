Fixed

- **An IPv4 peer is one host on every listener.** A dual-stack `[::]` listener
  reports it as `::ffff:a.b.c.d`, which escaped a refusal recorded for the
  plain address, and the other way round (#2898).
- **`--asmap` also groups inbound peers for eviction**, as in Core. They were
  grouped by address prefix (#2898).
- **A banned peer with the `noban` permission can connect to us**, as in Core.
  `setban` still ends the session it has (#2792).
- **A slow disk no longer stalls connections during `setban`.** The ban file is
  written outside the lock each dial and accept takes (#2792).
- **`listbanned` no longer returns `ban_reason`**, which Core removed (#2792).
- **A mistyped `.onion` or `.i2p` name is refused** instead of being sent to the
  system's DNS resolver (#2898).
- **A feeler connection no longer tells the peer our listen address** (#2898).
- **A `headers` message is stored whole when another connection stores headers at
  the same time**, or when it names a header twice (#2898).
- **One dead I2P peer no longer holds up every isolated broadcast.** Later
  transactions go out beside a send that takes longer than a minute (#2792).
