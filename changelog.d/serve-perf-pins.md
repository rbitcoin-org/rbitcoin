Fixed

- **Serve-perf tests pin the microsecond division.**
  Eight million nanoseconds across four serves is 2000 microseconds average, and a five-million-nanosecond max is 5000 microseconds.
