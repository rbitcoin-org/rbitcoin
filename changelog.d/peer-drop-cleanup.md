Fixed

- Initial sync no longer waits on a peer it already dropped. A slot removed after a stall, a slow-peer kick, or an aborted task now also releases its header requests and address budget.
- A header rewind whose new path is refused after the old blocks were disconnected now clears the state above the fork point.
- Header checks on a competing testnet chain read that chain's own difficulty, not the stored chain's, and use the node clock.
- A slow `--connect` peer is no longer disconnected for its download rate.
- A block no connected peer has no longer holds up the requests behind it, and a retired request is not sent again to a peer that cannot serve it.
