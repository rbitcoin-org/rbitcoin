# External findings (fuzzamoto / differential / redteam)

Consensus, P2P, and mempool issues reported against rbitcoin (Bitcoin Core primary vs
rbitcoin reference, or redteam static analysis). Numbered reports live beside this index.

| ID | Severity | Topic | Status | Regression (shipped) |
|----|----------|--------|--------|----------------------|
| [001](./001-disconnect-on-invalid-block.md) | medium | Peer disconnect on invalid relayed block (BIP-152) | fixed | `rbitcoin-net` `peer::cmpct_helpers_without_mempool_and_queue_out_closed` |
| [002](./002-store-corrupt-record-on-invalid-block.md) | low | Invalid block misclassified as store corrupt | fixed | `rbitcoin-query` `confirm_error::archive_unresolved_parent_is_missing_prevout_not_corrupt` |
| [003](./003-bip68-version-signedness-consensus-split.md) | high | BIP68 skipped for version with bit 31 set | fixed | `rbitcoin-consensus` `block::finality_tests::bip68_enforced_when_version_high_bit_set` |
| [004](./004-csv-nop-and-scriptnum-width.md) | high | CSV v1 no-op; CLTV/CSV 4-byte scriptnum | fixed | `rbitcoin-consensus` `script::interpreter::success_and_disabled_tests::csv_fails_when_tx_version_below_2` + Core script corpus |
| [005](./005-non-topological-block-accepted.md) | high | Non-topological same-block spends accepted | fixed | `rbitcoin-test` `consensus_rules::header_and_spending_boundaries` |
| [006](./006-p2sh-scriptsig-push-size.md) | medium | P2SH scriptSig pushes not limited to 520 bytes | fixed | `rbitcoin-consensus` `script::nested::p2sh_scriptsig_push_over_520_rejected` |
| [007](./007-p2sh-nested-witness-exactness.md) | medium | P2SH nested-witness scriptSig exactness / program rules | fixed | `rbitcoin-consensus` `script::nested` nested-witness malleation tests |
| [008](./008-p2tr-keypath-sighash-zero.md) | medium | P2TR key-path 65-byte sig with sighash byte 0x00 | fixed | `rbitcoin-consensus` `script::p2tr::bip341_tests::key_path_rejects_65_byte_sighash_byte_zero` |
| [009](./009-witness-commitment-reserved.md) | medium | Witness commitment empty/multi-item coinbase witness | fixed | `rbitcoin-query` `structure_rule_tests::s8_rejects_empty_or_multi_item_coinbase_witness_reserved` |
| [010](./010-mempool-confirmed-spentness.md) | medium | Mempool no confirmed-chain spentness check | fixed | `rbitcoin-mempool` `mempool_accept_life` |
| [011](./011-mempool-structural-chain-context.md) | medium | Mempool no structural chain-context validation | fixed | `rbitcoin-mempool` `accept::reject_non_final_locktime_height`, `accept::reject_immature_coinbase` |
| [012](./012-p2sh-redeem-not-executed.md) | high | P2SH redeem skipped when BIP16 looks off | fixed | `bip16_from_prev_mtp_exception_and_time` |
| [013](./013-bip68-unresolved-age-fail-open.md) | high | BIP68 unresolved coin age fails open | fixed | `bip68_unresolved_coin_age_fails_closed` |
| [014](./014-stranded-on-peer-reorg.md) | high | Stranded when peer reorgs (sync) | fixed | `peer_catchup_compact_reorg` |
| [015](./015-spend-rejected-block-outputs.md) | high | Spend outputs of a rejected block | fixed | cluster 017/019 + structural fail-closed |
| [016](./016-unknown-taproot-leaf-rejected.md) | critical | Unknown tapleaf version rejected | fixed | `script_path_accepts_leaf_0x50_with_annex_and_0xc2` |
| [017](./017-duplicate-txid-unconnected-instance.md) | medium | Txid resolve hits unconnected instance | fixed | `resolve_txid_prefers_connected_over_newer_unconnected` |
| [018](./018-compact-block-duplicate-tx.md) | high | Compact block duplicates a tx | fixed | `repeated_short_id_is_requested_not_duplicated` |
| [019](./019-bip30-not-enforced.md) | critical | BIP30 not enforced | fixed | cluster 015/017 + BIP34-gated batch |
| [020](./020-pending-child-after-reorg.md) | high | Pending child not connected after reorg | fixed | `peer_catchup_compact_reorg` |
| [021](./021-regtest-activation-heights.md) | low | Regtest BIP65/66 heights stale | fixed | `rbitcoin-consensus` `params::for_network_and_helpers` |
| [022](./022-stack-altstack-share-max-size.md) | high | `MAX_STACK_SIZE` ignored altstack on PushBytes / TUCK | fixed | `stack_and_altstack_share_max_size_on_pushdata` |
| [023](./023-tapscript-initial-stack-limits.md) | high | Tapscript initial witness stack skipped 1000/520 limits | fixed | `script_path_rejects_initial_stack_over_max_size` |
| [038](./038-tip-accept-lifetime.md) | high | Async tip-accept job must not borrow a dropped hub | fixed | `owned_job_finishes_after_waiter_abort` |
| [036](./036-electrum-public-surface.md) | critical | Public Electrum scan secret, join, and subscription caps | fixed | `sh_history_caps` |
| [035](./035-bip30-bip34-ancestry.md) | low | BIP30 skipped on signet after height 1 | fixed | `buried_rules_and_a_lying_header_path` |
| [034](./034-witness-padding-not-cached.md) | high | Witness padding cached as an invalid block hash | fixed | `hostile_peer_session`, `ibd_mutated_body_is_refetched_not_blacklisted` |
| [033](./033-ibd-intake-bounds.md) | critical | IBD path state and body bytes before validation | fixed | `rejected_header_batch_does_not_grow_path_or_explore` |
| [030](./030-header-accept.md) | critical | Invalid header held; zero prev wipes tip | fixed | `hostile_peer_session` |
| [029](./029-compact-tx-count.md) | critical | Compact block tx count and one partial per peer | fixed | `reconstruct_rejects_tx_count_above_weight_ratio`, `hostile_peer_session` |
| [032](./032-block-tx-count-alloc.md) | critical | Block tx count allocated before the payload was checked | fixed | `decode_block_precomputes_rejects_tx_count_past_payload` |
| [031](./031-signet-solution.md) | high | Signet solution CompactSize and pushes | fixed | `compact_size_and_solution_parse_errors` |
| [024](./024-talip-review-index.md) | — | Talip review index | index | closed: Q-71 left [`quality.md`](../quality.md) in `b07432f54`; review credited in [`CHANGELOG.md`](../../CHANGELOG.md) 0.8.0 |
| [025](./025-tapleaf-annex-prefix.md) | critical | Tapleaf `0x50` rejected | fixed | `script_path_accepts_leaf_0x50_with_annex_and_0xc2` |
| [026](./026-false-witness-program.md) | high | False witness program accepted | fixed | `false_witness_program_is_eval_false` |
| [027](./027-script-skip-wtxid.md) | critical | Script skip keyed by txid | fixed | `tip_script_pres_skips_only_matching_wtxid` |
| [028](./028-prevout-count.md) | high | Empty prevouts skipped script checks | fixed | `rbitcoin-consensus` `script::verify_routing_tests::script_job_build_rejects_unusable_prevouts` |
| [042](./042-milestone-anchor.md) | medium | Height milestone skipped a low-work fork | fixed | `low_work_fork_does_not_skip_even_at_the_milestone_height` |
| [041](./041-hygiene.md) | medium | P2PKH policy flags, RPC token, inv cap, log newlines | fixed | `peer_command_logs_have_no_raw_newline` |
| [037](./037-rpc-esplora-limits.md) | high | RPC body, work queue, waits, and Esplora client id | fixed | `unread_body_is_read_before_the_answer_up_to_the_cap` |
| [039](./039-io-lifetimes.md) | high | Store I/O buffer must outlive the submit | fixed | `enter_failure_with_pending_matches_the_hard_cap` |
| [047](./047-orphan-reserve.md) | medium | Orphan reserve can refuse every later orphan | fixed | `mempool_under_pressure` |
| [048](./048-standard-sigops.md) | medium | No standard sigop cap before the interpreter | fixed (block limit, not 16k) | `mempool_accept_life` (`sigop_block_budget`), `mempool_under_pressure` |
| [049](./049-rolling-min-fee.md) | medium | Full-mempool fee floor is a static bump | fixed | `mempool_under_pressure` |
| [050](./050-cluster-once.md) | low | Cluster rebuild once per input | fixed | `mempool_under_pressure` |
| [051](./051-rbfr-direct-set.md) | low | RBFR asks 1.25x of each direct conflict | fixed | `mempool_accept_life`, `replacement_is_priced_with_the_unconfirmed_coins_it_adds` |
| [046](./046-spend-durability.md) | high | Spend slot missing after the tip seal is unspent | fixed | `zeroed_spend_slot_after_tip_seal_rejects_respend` |
| [045](./045-addr-relay.md) | medium | Addr relay is one or two peers, not every peer | fixed | `hostile_peer_session` |
| [044](./044-local-auth.md) | low | Tor SAFECOOKIE, datadir `0700`, socket mode, overlay permissions | fixed | `tor_control_onion_lifecycle` |
| [043](./043-peer-send-buffer.md) | high | Unbounded per-peer outbound queue | fixed | `hostile_peer_session` |
| [040](./040-corrupt-bounds.md) | medium | Corrupt uleb128, seqsigwit lengths, and BDZ modulus | fixed | `read_packed_zero_modulus_or_vertices_is_corrupt` |
| [052](./052-livera-review-index.md) | — | Livera review index | index | closed: Q-72 left [`quality.md`](../quality.md) in `b07432f54`; review credited in [`CHANGELOG.md`](../../CHANGELOG.md) 0.8.0 |
| [053](./053-parent-req-cap.md) | critical | Parent-request tracker cap | fixed | `parent_req_stops_at_per_peer_cap` |
| [054](./054-wtxid-getdata.md) | low | Wtxid follow-up is a wtxid getdata | fixed | `wtxid_followup_is_requested_as_wtx` |
| [055](./055-decoy-rate.md) | high | Decoy packets count toward the rate window | fixed | `decoy_packet_is_handed_to_the_rate_hook` |
| [056](./056-inv-getdata-budget.md) | medium | Inv getdata charges the send budget | fixed | `inv_getdata_charges_send_budget` |
| [057](./057-block-getdata-budget.md) | medium | Block serving stops when the send budget is over | fixed | `getdata_over_send_budget_waits_for_writer` |
| [058](./058-tx-inv-batch.md) | medium | Mempool announcements batch into one inv | fixed | `tx_inv_over_one_thousand_is_two_messages` |
| [059](./059-rate-window-boundary.md) | low | Rate window keeps the previous second | fixed | `rate_limiter_boundary_does_not_grant_a_second_budget` |
| [060](./060-evict-newest-netgroup.md) | high | Evict the newest inbound in the largest netgroup | fixed | `half_the_rest_is_kept_by_uptime` |
| [061](./061-misbehavior-remembered.md) | high | Misbehavior disconnect is remembered in memory | fixed | `misbehavior_disconnect_refuses_the_same_address` |
| [062](./062-ibd-requested-progress.md) | high | Only a requested block moves the IBD stall clock | fixed | `unsolicited_block_does_not_refresh_progress` |
| [063](./063-rest-own-queue.md) | high | REST is off unless --rest is set | fixed | `rest_is_404_without_the_flag` |
| [064](./064-api-log-redaction.md) | medium | API logs redact scan secrets and extended keys | fixed | `api_call_redacts_scan_secrets_and_ext_privkeys` |
| [065](./065-sp-scan-window.md) | medium | Silent-payment scan stays inside 256 blocks | fixed | `parse_sub_labels_start_and_networks` |
| [066](./066-rpc-wait-cap.md) | medium | RPC accept times out and long-polls release the permit | fixed | `long_poll_does_not_hold_the_work_queue` |
| [067](./067-fuse8-segment.md) | medium | fuse8 segment length must be a power of two | fixed | `fuse8_segment_length_must_be_power_of_two` |
| [068](./068-published-end.md) | medium | Body reads compare the caller's published end | fixed | `body_read_past_published_end_is_corrupt` |
| [069](./069-uring-drop-drain.md) | high | io_uring drop does not free a buffer still in the kernel | fixed | `drain_guard_drop_with_leftover_pending_aborts` |
| [070](./070-manifest-length.md) | low | Manifest and txstat lengths must fit the file | fixed | `map_prefix_longer_than_file_is_corrupt`, `txstat_blob_longer_than_the_file_is_corrupt` |
| [071](./071-datadir-lock-symlink.md) | low | Datadir lock does not follow a symlink | fixed | `lock_file_does_not_follow_a_symlink` |
| [072](./072-pool-write-slice.md) | low | Pool write jobs use a shared slice | fixed | `io_session_pool` write arm (`from_raw_parts`) |
| [073](./073-testnet-milestone-scripts.md) | medium | Omitted testnet milestone checks every script | fixed | `p3_default_milestone_heights` |
| [074](./074-tip-body-orphan-bytes.md) | medium | Tip-follow bodies and one peer's orphans are bounded | fixed | `pending_block_over_four_megabytes_is_not_parked` |
| [075](./075-secret-debug.md) | low | Secret debug output is redacted | fixed | `debug_does_not_print_secret_bytes` |
| [076](./076-bip68-genesis-median.md) | low | Height 0 is a genesis coin for BIP68 | fixed | `bip68_height_zero_time_lock_uses_the_median` |
| [077](./077-empty-median.md) | low | Empty median time is an error | fixed | `empty_median_time_is_an_error` |
| [078](./078-version-nonce.md) | low | Version nonce comes from the CSPRNG | fixed | `rand_nonce_changes` |
| [079](./079-recent-reject-cap.md) | low | Recent-reject set stops at 4096 | fixed | `recent_rejects_roll_instead_of_refusing` |
| [080](./080-tor-control-password.md) | low | Tor control password rejects a line break | fixed | `tor_control_password_rejects_a_line_break` |
| [081](./081-conf-error-line.md) | low | Conf errors name the file and line | fixed | `conf_error_names_the_file_and_line` |
| [082](./082-invalid-hash-cap.md) | low | Invalid-hash set stops at 4096 | fixed | `invalid_hash_set_stops_at_the_cap` |
| [083](./083-mempool-expiry-cursor.md) | low | Mempool expiry runs without a new admission | fixed | `expire_stale_drops_old_tx_without_a_new_accept` |
| [084](./084-findanddelete-empty-sig.md) | critical | Empty sig in legacy CHECKMULTISIG did not delete OP_0 from scriptCode | fixed | `legacy_multisig_empty_sig_deletes_op_0_from_script_code` |
| [085](./085-64-byte-tx-mutation.md) | high | Coinbase-less 64-byte body cached as an invalid block hash | fixed | `hostile_peer_session`, `peer_header_dos_and_self_announce`, `prefilled_64_byte_body_without_coinbase_is_not_a_block`, `ibd_mutated_body_is_refetched_not_blacklisted`, `rpc_regtest_from_genesis` |
| [086](./086-p2sh-spk-stack-size.md) | high | P2SH spend skipped the scriptPubKey `MAX_STACK_SIZE` check | fixed | `p2sh_script_pubkey_push_counts_against_max_stack_size` |
| [087](./087-forward-spend-in-batch.md) | critical | Spend of a later block in one confirm batch accepted | fixed | `same_batch_spend_of_a_later_block_is_missing`, `batched_spend_of_a_later_block_is_rejected_alone`, `spender_below_its_create_height_is_corrupt` |
| [088](./088-tip-chain-selection.md) | high | Tip-follow chain selection: total-work ranking, failed-branch prefix, sibling header check, reorg depth | partial (F3 reorg depth open) | `held_branch_with_more_total_work_beats_an_earlier_local_tie`, `failed_branch_tip_keeps_the_heavier_valid_prefix`, `sibling_claiming_more_work_with_wrong_bits_keeps_the_tip` |
| [089](./089-missing-parent-verdict.md) | high | IBD halted on a block that spends an unknown txid; no verdict | fixed | `ibd_spend_of_an_unknown_txid_is_invalid`, `spend_of_a_create_the_head_lost_is_not_invalid`, `spend_of_an_unknown_txid_after_restart_is_invalid` |
| [090](./090-getdata-serve-pause.md) | medium | Served getdata past the writer queue was dropped | fixed | `getdata_past_serve_cap_waits_for_writer`, `paused_session_still_times_out_a_silent_peer`, `paused_getdata_tail_is_served_before_the_next_getdata`, `uncounted_bodies_do_not_open_serve_slots` |
| [092](./092-orphan-promote-stack.md) | medium | Orphan promotion recurses down the parked chain | fixed | `orphan_chain_promotes_to_the_cluster_cap`, `parked_chain_promotes_in_one_frame`, `package_inside_promote_admits_parent_orphans` |
| [093](./093-history-window.md) | high | History catch-up scans every block in the window | fixed | `history_window_wider_than_eight_weeks_is_refused`, `height_window_reads_spend_slots_not_blocks` |
| [094](./094-electrum-write-deadline.md) | high | Electrum writes have no deadline | fixed | `stalled_electrum_write_is_closed`, `stalled_scripthash_push_ends_the_connection` |
| [095](./095-sv2-idle-deadline.md) | high | SV2 session has no idle deadline after setup | opt-in | `session_silent_after_constraints_is_dropped_at_the_idle_deadline` |
| [096](./096-unconfirmed-rbf-input.md) | medium | Replacement may add an unconfirmed input | fixed | `replacement_is_priced_with_the_unconfirmed_coins_it_adds` |
| [097](./097-recent-invalid-cap.md) | low | Invalid-txid set clears at 4096 | fixed | `recent_invalid_keeps_the_oldest` |
| [098](./098-overlay-discourage.md) | medium | Overlay misbehavior is not remembered | fixed | `overlay_misbehavior_discourages_that_net`, `overlay_refusal_ignores_the_port`, `slot_evict_does_not_block_an_outbound_dial`, `only_a_manual_dial_reaches_a_discouraged_address`, `ibd_dial_refuses_a_discouraged_net` |
| [099](./099-esplora-get-broadcast.md) | medium | GET /broadcast has no Origin check | fixed | `esplora_unix_internal` |
| [100](./100-script-pool-panic.md) | medium | Script-pool panic sticks the wave | fixed | `chunk_panic_releases_the_wave` |
| [101](./101-bobberb-remote-index.md) | — | Remote-limit review index | — | — |
| [102](./102-fuse8-body-length.md) | high | fuse8 body length cannot wrap the size check | fixed | `fuse8_wrapped_body_length_is_corrupt` |
| [103](./103-fuse8-segment-multiple.md) | high | fuse8 segment count must divide the array | fixed | `fuse8_segment_count_must_be_a_multiple_of_segment_length` |
| [104](./104-body-read-cap.md) | high | A body read is capped before it allocates | fixed | `body_read_above_the_cap_is_refused`, `index_read_above_the_cap_is_refused` |
| [105](./105-scripthash-page-cycle.md) | high | Scripthash page walks stop on a cycle | fixed | `scripthash_page_cycle_is_corrupt`, `scripthash_page_free_cycle_is_corrupt`, `scripthash_page_free_revisit_is_corrupt` |
| [106](./106-historical-bitrot.md) | medium | Historical body bit-rot is an accepted reindex | accepted | none |
| [107](./107-torn-spend-page.md) | medium | A torn spend page below the durable marker stays | fixed | `historical_page_stays_unwritten_while_in_the_delta` |
| [108](./108-bobberb-store-index.md) | — | Bobberb store-integrity index | accepted | — |
| [109](./109-filter-send-budget.md) | medium | Filter replies and compact blocks under-counted the send budget | fixed | `filter_and_compact_block_replies_charge_their_consensus_payload` |
| [110](./110-getcfilters-budget.md) | medium | `getcfilters` kept queueing after the send budget | fixed | `getcfilters_parks_the_rest_past_the_send_budget`, `getcfcheckpt_returns_a_header_every_thousand_heights` |
| [111](./111-pong-send-budget.md) | medium | Pongs were uncharged, and IBD pings were not rate-limited | fixed | `one_charged_pong_keeps_the_queued_nonce`, `writer_sends_the_queued_pong_then_a_later_nonce_behind_the_replies`, `ibd_pings_coalesce_and_overflow_the_message_window` |
| [112](./112-stall-solicited-bytes.md) | medium | Stall counted unsolicited socket bytes as block progress | fixed | `disconnect_stalled_drops_a_peer_sending_only_unsolicited_bytes`, `disconnect_stalled_keeps_a_peer_still_sending_a_block`, `relative_slow_zero_throughput_uses_solicited_bytes`, `open_block_bytes_count_a_frame_past_a_headers_message`, `block_progress_stamp_records_solicited_bytes` |
| [113](./113-proved-header-adopt.md) | medium | A proved header walk rewrote `header.adopt` on every short batch | fixed | `proved_short_batches_do_not_rewrite_header_adopt`, `promoting_a_challenger_persists_that_chains_tip` |
| [114](./114-respend-after-rejected-write.md) | critical | Re-spend of a same-block spend connects after a merged IBD write rejects | fixed | `respend_of_a_same_block_spend_rejects_on_single_block_retry`, `merged_respend_of_a_same_block_spend_is_rejected_alone` |
| [115](./115-sp-scan-history.md) | medium | Silent-payment scan dropped history older than 256 blocks (follows 065) | fixed | `sp_timestamp_start_finds_a_payment_older_than_one_chunk` |
| [116](./116-reconnected-in-block-spend.md) | critical | A reconnected block lost the outputs it spent inside itself | fixed | `reconnected_block_keeps_its_in_block_spend_across_checkpoints`, `reconnected_block_in_block_spend_without_checkpoints`, `reconnected_block_in_block_spend_checkpoint_while_active`, `reconnected_block_in_block_spend_checkpoint_after_disconnect` |

**012–021:** fuzzamoto differential report (`rbitcoin-report.tar.gz`, baseline
`8f3990f`). Report-local 001–010 are **renumbered** here. Identity/BIP30
(015/017/019) is one cluster (`TipOnly` confirm lookup + fail-closed height).

**Policy:** Core `script_tests` / `tx_valid` / `tx_invalid` corpora must pass **every**
data row with **no allowlist**. Do not commit if those tests fail. Findings stay
**fixed** with a named regression on the shipped path. A green regression means
the write-up stays closed. Do not re-derive the bug from the narrative unless
that test fails.

**006–009:** consensus accept-invalid (zip 2026-08-10) — **fixed** in-tree. **010–011:**
mempool remediation **fixed** (Coin spentness + structural tip checks + fee path).

Remediation (2026-08): 001–005 fixed in-tree; see each file **Status** and **Regression**.
