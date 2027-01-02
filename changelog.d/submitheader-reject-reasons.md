Fixed

- **`submitheader` returns Core's reject reasons.** The error message was
  internal text such as `consensus: pow invalid`. It is now `high-hash`,
  `time-too-new`, `bad-diffbits` or `bad-version(0x...)`, and the unknown
  parent message names the parent hash.
