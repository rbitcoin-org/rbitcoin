Fixed

- **Store tests pin table-file grow steps and the footer, header, publish,
  and byte-range compares the nightly mutants left open.** Past 64 MiB the
  next byte adds the 256 MiB headroom. Doubling, the tight 1 MiB step, and
  64 KiB alignment stay on the tests those paths already had. A grow past
  1 GiB does not fit the CI tmpfs, so that headroom stays open.
