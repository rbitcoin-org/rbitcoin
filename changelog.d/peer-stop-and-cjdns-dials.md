Fixed

- A peer that is disconnected while its handshake finishes stays disconnected.
  It could come back as a new session with the same id (#2887).
- `addnode remove`, a disconnect by address, and a changed `--connect` hostname
  find a CJDNS peer. A CJDNS feeler no longer goes through `--proxy` (#2887).
- A feeler gives up after the same connect timeout as other dials (#2887).
- An inbound connection waiting for an evicted peer's slot no longer holds up
  the ones behind it (#2887).
