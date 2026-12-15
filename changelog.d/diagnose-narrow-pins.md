Fixed

- **Diagnose tests pin a narrow head mask and one row per fk.**
  A 16-bit table takes the page-slot mask. The new asserts fail when a narrower head keeps an unreduced probe sum, or lists the same fk twice.
