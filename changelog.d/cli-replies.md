Fixed

- **`rbitcoin-cli` reads chunked replies**, which some reverse proxies send,
  and refuses a reply over 1 GiB (#2890).
- **`rbitcoin-cli` refuses a token file or `--rpc-url` host with a line break
  in it**, which would have added a header to the request (#2890).
