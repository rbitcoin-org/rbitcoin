Fixed

- **`submitblock` sends `cmpctblock` to high-bandwidth peers before
  connect.** A submitted block was first announced after script checks
  and connect, from the tip announcement. Like a block received over P2P,
  and like Core's `NewPoWValidBlock`, a submitted block that extends the
  tip now goes to peers that sent `sendcmpct` announce=1 and have the
  parent as soon as the block checks pass.
