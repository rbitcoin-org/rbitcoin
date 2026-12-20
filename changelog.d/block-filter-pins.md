Fixed

- **Store tests pin block-filter open, roll, and truncate bounds the nightly
  mutants left open.** A short meta returns its own error. A range that
  starts on the last slot of a segment and ends in the next segment stays on
  those rows. A record that starts at `u32::MAX` stays in the open segment.
  A truncate of the first height in a later segment keeps that segment.
