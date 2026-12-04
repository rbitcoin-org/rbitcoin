Added

- **`--version-bits-params deployment:start:end[:min_activation_height]`**
  (conf `version_bits_params=`) sets a BIP9 deployment's start time,
  timeout and minimum activation height, as Core's `-vbparams` does. A
  start of `-1` makes the deployment always active and `-2` never active.
  Mainnet refuses it; other networks accept it, as in Core. The Core
  functional harness maps `-vbparams` to it.
