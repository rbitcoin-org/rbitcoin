Fixed

- **Config bounds for tip age and an existing cold datadir.** A negative `max_tip_age` is rejected and zero is kept, and a cold directory that already exists keeps its mode.
