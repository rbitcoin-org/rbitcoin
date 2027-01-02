Fixed

- **`getmempoolinfo` `optimal` tells the truth.** It was always `true`. It is
  now `false` while some cluster's linearization ran out of its budget, as in
  Core (#927).
