Changed

- **Dead self-announce and address-manager test hooks are deleted and peer tests are consolidated.** `LivePeer::take_local_addr_due`, `SelfAnnounceLink::is_clearnet`, `PeerHub::advertise_local_socket`, and `AddrMan::take_outbound_offset_occupied` had no production callers; self-announce tests now use `take_self_announce_msg` and repetitive chain, compact-block announce, and ping/pong test clusters share fixtures.
