Fixed

- **Store tests pin silent-payment tweak bounds.** A record starting at
  `u32::MAX` stays on the first segment. A range read continues onto the
  next segment, and truncate keeps that segment's boundary slot. A tweak
  one byte short of 34 drops its slot. A nonzero origin keeps
  `new_tip - origin + 1` heights.
