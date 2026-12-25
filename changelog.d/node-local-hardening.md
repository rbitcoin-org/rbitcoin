Changed

- **The node refuses an SV2 authority key file that other users can read.**
  `--sv2-tp-authority-sec-file` must not be readable by others or writable by
  its group. Run `chmod 0600` on the file, or make a new key if others could
  have read it. A NixOS credential already qualifies (#2900).
- **`--api-log` refuses a symlink.** The node would create, or change the mode
  of, whatever the link names (#2900).
- **`importmempool` refuses a pipe or a device,** and stops after the version
  of a file in another format instead of reading all of it (#2900).
- **A missing or wrong RPC credential on `/rest/` gets 401 when `--rest` is off.** It got
  404 and kept its connection open (#2900).
- **An RPC call keeps its `--rpc-work-queue` slot until it ends,** also when
  its client disconnects first (#2900).
- **An SV2 client that reads a reply slower than 16 KiB/s is closed.** It could
  hold its session slot for hours by taking a few bytes at a time (#2900).
- **The API log redacts every SLIP-0132 private key prefix,** and keys that an
  earlier redaction pulls into the logged text (#2900).
- **The NixOS module keeps the data directories at 0700** when a socket, token
  file, or API log is inside one (#2900).
- **Tor onion keys are written through a rename** into a directory only the
  node's user can open (#2900).
