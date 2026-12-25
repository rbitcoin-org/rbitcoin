Fixed

- A replacement may add an unconfirmed coin, as in Core. It was refused with
  `adds unconfirmed input`, which kept Core Lightning from bumping an anchor
  with its own change (#2872).
- A replacement has to pay more than what it evicts and improve the mempool's
  feerate diagram, as in Core, or else beat each conflict by 1.25 times, not
  their sum. The replacement's feerate counts its unconfirmed ancestors, and a
  conflict's counts the child that pays for it (#2872, #2897).
- The outputs of a transaction's unconfirmed parents are scanned for dust only
  once the transaction fits the cluster limits (#2897).
