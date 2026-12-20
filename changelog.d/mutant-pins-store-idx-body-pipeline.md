Fixed

- **Store tests pin idx body peeks.** A span that starts on a later page
  stays split past 256 KiB, a failed pread keeps ENOSPC, and a short
  extend read does not mark the window ok.
