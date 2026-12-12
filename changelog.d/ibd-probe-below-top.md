Fixed

- **IBD keeps asking a peer at the chain tip for blocks once the header
  queue reaches that tip.** A chain probe asked for headers after the path top,
  and a peer whose chain ended there answered empty, which also is what a
  peer without that block may send. Such a peer was then asked from the
  confirmed tip, which shows at most 2,000 heights, and it was probed
  again at most every 10 s, so on a fast chain it sat idle between
  probes. The probe now asks after the path block below the top. The
  reply starts with the top, so one probe shows the whole path. A peer
  whose chain ended and that then announces a later path block, or a
  block this node has not seen, is probed again.
