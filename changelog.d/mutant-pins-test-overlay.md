Fixed

- **Test harness pins overlay helper deadlines.** A closed port, a dropped
  SOCKS greeting, an INVALID_KEY SAM reply, a wrong onion port, and an
  empty file each fail once, then the helper returns the later success.
