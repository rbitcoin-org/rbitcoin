Fixed

- **A held UTXO publish is not the sampled view.** `still_current` is false while `hold_utxo_view` keeps the stamp odd, even when the tip has not moved.
