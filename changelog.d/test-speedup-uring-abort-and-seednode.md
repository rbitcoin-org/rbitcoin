Changed

- **Faster store abort-contract and node seednode tests.**
  `uring_session::inflight_and_leftover_sqe_abort_contracts` disables core dumps
  (`RLIMIT_CORE = 0` and `PR_SET_DUMPABLE = 0`) in its intentional `SIGABRT`
  child processes so the kernel does not invoke `systemd-coredump`, and spawns
  all abort cases concurrently instead of sequentially.
  `hostname_seednode_is_dialed_from_an_empty_book` and
  `onion_seednode_reaches_socks_from_operator_config` stop the node via RPC
  `stop` as soon as the dial arrives instead of waiting out a fixed 2 s
  `max_run_secs` timer.
