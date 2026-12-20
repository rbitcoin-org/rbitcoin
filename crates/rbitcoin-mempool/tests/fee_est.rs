use rbitcoin_mempool::fee_est::*;

/// Capacity, horizon, confidence schedule, fill fraction, and lambda multiplier.
#[test]
fn capacity_and_confidence_schedule() {
    assert_eq!(capacity_wu(1), BLOCK_WEIGHT_WU);
    assert_eq!(capacity_wu(3), 3 * BLOCK_WEIGHT_WU);
    assert_eq!(capacity_wu(0), BLOCK_WEIGHT_WU);
    assert_eq!(horizon_secs(2), 1200);
    assert_eq!(inflow_horizon_secs(1), 600);
    assert_eq!(inflow_horizon_secs(144), INFLOW_HORIZON_CAP_SECS);
    assert_eq!(fine_candidate_rates(), default_candidate_rates());
    assert_eq!(fine_candidate_rates()[0], 100);
    assert_eq!(*fine_candidate_rates().last().unwrap(), 1_000_000);

    assert!((inclusion_confidence(1) - 0.999).abs() < 1e-12);
    assert!((inclusion_confidence(2) - 0.99).abs() < 1e-12);
    assert!((inclusion_confidence(1008) - 0.99).abs() < 1e-12);
    assert!((fill_frac(0.999) - 0.80).abs() < 1e-12);
    assert!((fill_frac(0.99) - 0.95).abs() < 1e-12);
    assert!((lambda_mult(0.999) - 2.0).abs() < 1e-12);
    assert!((lambda_mult(0.99) - 1.0).abs() < 1e-12);
    assert_eq!(effective_capacity_wu(1), 3_200_000);
    assert_eq!(
        effective_capacity_wu(2),
        (2.0_f64 * 4_000_000.0 * 0.95).round() as u64
    );
}

/// Bucket ladder geometry: edges, count, indexing, decade density, strict floor.
#[test]
fn bucket_ladder_geometry() {
    let edges = &FEE_BUCKET_EDGES_SAT_PER_KVB;
    assert_eq!(bucket_count(), edges.len() + 1);
    assert_eq!(
        (edges[0], edges[100], *edges.last().unwrap()),
        (100, 1_000, 1_000_000)
    );
    assert_eq!(bucket_index(edges[0] - 1), 0);
    assert_eq!(bucket_index(edges[0]), 0);
    assert_eq!(bucket_index(edges[1] - 1), 0);
    assert_eq!(bucket_index(edges[1]), 1);
    assert_eq!(bucket_index(*edges.last().unwrap()), edges.len() - 1);
    assert_eq!(bucket_index(edges.last().unwrap() + 1), edges.len());
    assert_eq!(first_bucket_above(edges[0]), 1);
    assert_eq!(first_bucket_above(*edges.last().unwrap()), edges.len());
    assert_eq!(
        first_bucket_above(edges.last().unwrap() + 1),
        edges.len() + 1
    );

    assert!(edges.windows(2).all(|w| w[0] < w[1]));
    for (lo, hi) in [
        (100u64, 1_000),
        (1_000, 10_000),
        (10_000, 100_000),
        (100_000, 1_000_000),
    ] {
        let n = edges.iter().filter(|e| (lo..hi).contains(e)).count();
        assert!((90..=110).contains(&n), "decade {lo}..{hi} has {n} edges");
    }
    for anchor in [100u64, 1_000, 10_000, 100_000, 1_000_000] {
        assert!(edges.contains(&anchor), "decade anchor {anchor} missing");
    }
}

/// `min_rate_for_capacity`: zero-inflow frontier, high-bucket inflow lift,
/// target-block monotonicity, N=1 fill/lambda stress, and point-mass step &
/// bucket-floor quoting.
#[test]
fn min_rate_for_capacity_inflow_stress_and_point_mass_quoting() {
    let rates = default_candidate_rates();
    let zero_inflow = vec![0u64; bucket_count()];

    // 1. Zero inflow fits at lowest candidate; larger target never raises rate.
    let stock_2m = |r: u64| if r < 1000 { 2_000_000 } else { 0 };
    let r = min_rate_for_capacity(stock_2m, &zero_inflow, 1, &rates).expect("fits");
    assert_eq!(r, rates[0]);
    assert!(min_rate_for_capacity(stock_2m, &zero_inflow, 5, &rates).unwrap() <= r);

    // 2. High-bucket inflow clears competing floor.
    let mut hot_inflow = vec![0u64; bucket_count()];
    let hi = bucket_index(50_000);
    hot_inflow[hi] = 50_000;
    let cold = min_rate_for_capacity(|_| 0, &zero_inflow, 1, &rates).unwrap();
    let hot = min_rate_for_capacity(|_| 0, &hot_inflow, 1, &rates).unwrap();
    assert!(hot >= cold && hot >= FEE_BUCKET_EDGES_SAT_PER_KVB[hi]);

    // 3. Monotone in target blocks; N=1 80% fill and 2× lambda stress both raise rate vs N=6.
    let stock_35m = |r: u64| if r < 5_000 { 3_500_000 } else { 0 };
    let mut modest = vec![0u64; bucket_count()];
    modest[bucket_index(1_000)] = 1_000;
    let r1 = min_rate_for_capacity(stock_35m, &modest, 1, &rates).unwrap();
    let r3 = min_rate_for_capacity(stock_35m, &modest, 3, &rates).unwrap();
    let r10 = min_rate_for_capacity(stock_35m, &modest, 10, &rates).unwrap();
    assert!(r10 <= r3 && r3 <= r1);

    let f1 = min_rate_for_capacity(stock_35m, &zero_inflow, 1, &rates).unwrap();
    let f6 = min_rate_for_capacity(stock_35m, &zero_inflow, 6, &rates).unwrap();
    assert!(f1 >= 5_000 && f6 == rates[0] && f1 > f6);

    let mut lam_inflow = vec![0u64; bucket_count()];
    lam_inflow[bucket_index(1_000)] = 4_000;
    assert!(
        min_rate_for_capacity(|_| 0, &lam_inflow, 1, &rates).unwrap()
            >= min_rate_for_capacity(|_| 0, &lam_inflow, 6, &rates).unwrap()
    );

    // 4. Point-mass inflows quote their exact log step / bucket floor.
    let fine = fine_candidate_rates();
    for (rate, lo, hi) in [(260u64, 200u64, 300u64), (4_900, 2_000, 4_900)] {
        let mut inflow = vec![0u64; bucket_count()];
        inflow[bucket_index(rate)] = 3_000;
        let quoted = min_rate_for_capacity(|_| 0, &inflow, 1, &fine).unwrap();
        assert!(quoted > lo && quoted <= hi, "rate {rate} quoted {quoted}");
    }
    for rate in [1_500u64, 4_900] {
        let mut inflow = vec![0u64; bucket_count()];
        inflow[bucket_index(rate)] = 3_000;
        let floor = FEE_BUCKET_EDGES_SAT_PER_KVB[bucket_index(rate)];
        let quoted = min_rate_for_capacity(|_| 0, &inflow, 1, &fine).unwrap();
        assert_eq!(quoted, floor, "rate {rate}");
        assert!(quoted <= rate);
    }
}

/// `blend_sat_kvb`, `warmup_blend`, and `flow_for_depth`.
#[test]
fn flow_history_and_warmup_blending() {
    // 1. blend_sat_kvb: flow at N=1, history at N=144, weighted at N=2, None fallbacks.
    assert_eq!(blend_sat_kvb(Some(5_000), Some(2_000), 1), Some(5_000));
    let r144 = blend_sat_kvb(Some(5_000), Some(2_000), 144).unwrap();
    assert!((r144 as i64 - 2_000).abs() < 5, "{r144}");
    let r2 = blend_sat_kvb(Some(5_000), Some(2_000), 2).unwrap();
    assert!(r2 > 4_000 && r2 < 5_000, "{r2}");
    assert_eq!(blend_sat_kvb(Some(9_000), None, 6), Some(9_000));
    assert_eq!(blend_sat_kvb(None, Some(3_000), 6), Some(3_000));
    assert_eq!(blend_sat_kvb(None, None, 6), None);

    // 2. warmup_blend and underfull flow_for_depth.
    assert_eq!(warmup_blend(0.0, Some(4_000), Some(1_000)), Some(4_000));
    assert_eq!(warmup_blend(1.0, Some(4_000), Some(1_000)), Some(1_000));
    assert_eq!(warmup_blend(0.5, Some(1_000), Some(3_000)), Some(2_000));
    for a in [0.0, 0.5, 1.0] {
        assert_eq!(warmup_blend(a, Some(4_000), None), Some(4_000));
    }
    assert_eq!(warmup_blend(0.0, None, Some(8_000)), None);
    assert_eq!(warmup_blend(0.25, None, Some(8_000)), None);
    assert_eq!(warmup_blend(1.0, None, Some(8_000)), Some(8_000));
    assert_eq!(warmup_blend(0.0, None, None), None);

    assert!(blend_weight(5) >= NEAR_BLEND_FLOOR && blend_weight(6) < NEAR_BLEND_FLOOR);
    assert_eq!(flow_for_depth(Some(5_000), None, 1), Some(5_000));
    assert_eq!(flow_for_depth(Some(5_000), None, 5), Some(5_000));
    assert_eq!(flow_for_depth(Some(5_000), None, 6), None);
    assert_eq!(flow_for_depth(Some(5_000), None, 144), None);
    assert_eq!(flow_for_depth(None, None, 1), None);
    assert_eq!(flow_for_depth(Some(4_000), Some(3_000), 1), Some(4_000));
    assert_eq!(flow_for_depth(None, Some(3_000), 144), Some(3_000));
}

/// `published_depth_rate` and `depth_rate_sat_kvb` cold/mid/warm blending.
#[test]
fn published_and_depth_rate_blending() {
    // 1. published_depth_rate (cold α=0, mid α=0.5, warm α=1, N=1 confirm floor vs N=2).
    assert_eq!(
        published_depth_rate(1, 0.0, Some(500), Some(2_000), Some(1_000), Some(9_000)),
        Some(2_000)
    );
    assert_eq!(
        published_depth_rate(1, 1.0, Some(500), Some(2_000), Some(1_000), Some(9_000)),
        Some(9_000)
    );
    assert_eq!(
        published_depth_rate(1, 1.0, Some(500), Some(2_000), Some(1_000), None),
        Some(500)
    );
    assert_eq!(
        published_depth_rate(1, 0.0, None, None, None, Some(9_000)),
        None
    );
    assert_eq!(
        published_depth_rate(1, 0.25, Some(500), None, None, None),
        None
    );
    assert_eq!(
        published_depth_rate(1, 1.0, Some(500), None, None, None),
        Some(500)
    );
    assert_eq!(
        published_depth_rate(1, 1.0, None, None, None, Some(9_000)),
        Some(9_000)
    );
    assert_eq!(
        published_depth_rate(2, 0.0, Some(1_000), Some(1_000), Some(5_000), Some(9_000)),
        Some(5_000)
    );
    let warm =
        published_depth_rate(2, 1.0, Some(1_000), Some(1_000), Some(5_000), Some(9_000)).unwrap();
    assert!(warm > 1_000 && warm < 3_000, "{warm}");
    assert_eq!(
        published_depth_rate(1, 0.5, Some(1_000), None, Some(3_000), None),
        Some(2_000)
    );

    // 2. depth_rate_sat_kvb warm vs cold flow.
    assert_eq!(
        depth_rate_sat_kvb(1, true, Some(1_000), None, Some(9_000)),
        Some(1_000)
    );
    assert_eq!(
        depth_rate_sat_kvb(1, true, None, None, Some(9_000)),
        Some(9_000)
    );
    let w_lo = depth_rate_sat_kvb(2, true, Some(1_000), Some(1_000), Some(9_000)).unwrap();
    let w_hi = depth_rate_sat_kvb(2, true, Some(9_000), Some(9_000), Some(1_000)).unwrap();
    assert!(w_lo > 1_000 && w_lo < 3_000 && w_hi > 7_000 && w_hi < 9_000);
    assert_eq!(
        depth_rate_sat_kvb(2, false, Some(100), Some(100), Some(4_000)),
        Some(4_000)
    );
    assert_eq!(
        depth_rate_sat_kvb(1, false, Some(100), None, Some(4_000)),
        Some(4_000)
    );
    assert_eq!(
        depth_rate_sat_kvb(2, false, None, Some(6_000), Some(4_000)),
        Some(6_000)
    );
    assert_eq!(
        depth_rate_sat_kvb(2, false, Some(6_000), Some(6_000), None),
        None
    );
}

/// Statistics and monotonicity helpers (`block_individual_p10_sat_kvb`,
/// `percentile_sat`, `enforce_monotone_desc`, `hold_defined_then_monotone`).
#[test]
fn p10_percentile_and_monotonicity() {
    // 1. Vsize-weighted p10 and percentile ranking.
    assert_eq!(
        block_individual_p10_sat_kvb(&[(1_000, 400), (5_000, 400), (9_000, 400), (1, 400)], 100),
        Some(10_000)
    );
    assert_eq!(block_individual_p10_sat_kvb(&[(1, 400)], 100), None);
    assert_eq!(block_individual_p10_sat_kvb(&[], 100), None);
    assert_eq!(
        block_individual_p10_sat_kvb(&[(1, 5), (3, 10)], 100),
        Some(500)
    );
    assert_eq!(
        block_individual_p10_sat_kvb(&[(1, 5), (18, 72)], 100),
        Some(500)
    );

    assert_eq!(percentile_sat(vec![], 50), None);
    assert_eq!(percentile_sat(vec![10, 40, 20, 30], 0), Some(10));
    assert_eq!(percentile_sat(vec![10, 40, 20, 30], 50), Some(20));
    assert_eq!(percentile_sat(vec![10, 40, 20, 30], 100), Some(40));

    // 2. Monotonicity helpers.
    let mut r = [5_000u64, 6_000, 2_000, 3_000];
    enforce_monotone_desc(&mut r);
    assert_eq!(r, [5_000, 5_000, 2_000, 2_000]);
    let mut flat = [4_000u64, 4_000, 1_000];
    enforce_monotone_desc(&mut flat);
    assert_eq!(flat, [4_000, 4_000, 1_000]);

    let mut holes = [Some(5_000), Some(900), None, None];
    hold_defined_then_monotone(&mut holes);
    assert_eq!(holes, [Some(5_000), Some(900), Some(900), Some(900)]);
    let mut empty = [None, None];
    hold_defined_then_monotone(&mut empty);
    assert_eq!(empty, [None, None]);
    let mut mid = [None, Some(200), None];
    hold_defined_then_monotone(&mut mid);
    assert_eq!(mid, [None, Some(200), Some(200)]);
}

/// Piecewise-linear interpolation, clamping, mismatched tables, and monotonicity.
#[test]
fn piecewise_linear_fee_curve() {
    assert_eq!(fee_at_target_sat_kvb(&[], &[], 1), None);
    assert_eq!(fee_at_target_sat_kvb(&[1], &[], 1), None);

    let depths = [1, 2, 3, 4, 5, 6, 10, 20, 144, 504, 1008];
    let rates = [
        None,
        None,
        Some(9_000),
        Some(8_000),
        Some(7_000),
        Some(6_000),
        Some(5_000),
        Some(4_001),
        Some(3_000),
        Some(2_000),
        Some(1_000),
    ];
    assert_eq!(fee_at_target_sat_kvb(&depths, &rates, 3), Some(9_000));
    assert_eq!(fee_at_target_sat_kvb(&depths, &rates, 10), Some(5_000));
    assert_eq!(fee_at_target_sat_kvb(&depths, &rates, 1008), Some(1_000));
    assert_eq!(fee_at_target_sat_kvb(&depths, &rates, 82), Some(3_501));
    assert_eq!(fee_at_target_sat_kvb(&depths, &rates, 1), None);
    assert_eq!(fee_at_target_sat_kvb(&depths, &rates, 2), None);
    assert_eq!(fee_at_target_sat_kvb(&depths, &rates, 1009), Some(1_000));
    assert_eq!(fee_at_target_sat_kvb(&depths, &rates, 5000), Some(1_000));

    let slope_depths = [10, 20];
    let slope_rates = [Some(10_000u64), Some(5_000)];
    assert_eq!(fee_at_target_sat_kvb(&slope_depths, &slope_rates, 9), None);
    let steps: Vec<u64> = (10..=20)
        .map(|t| fee_at_target_sat_kvb(&slope_depths, &slope_rates, t).unwrap())
        .collect();
    assert_eq!(
        steps,
        [10_000, 9_500, 9_000, 8_500, 8_000, 7_500, 7_000, 6_500, 6_000, 5_500, 5_000]
    );
    let log_w = (12f64.ln() - 10f64.ln()) / (20f64.ln() - 10f64.ln());
    let log_12 = (10_000.0 + (5_000.0 - 10_000.0) * log_w).round() as u64;
    assert_ne!(steps[2], steps[0]);
    assert_ne!(steps[2], log_12);

    let hold_only = [10u32, 20, 144];
    let hold_rates = [Some(5_000u64), None, None];
    assert_eq!(
        fee_at_target_sat_kvb(&hold_only, &hold_rates, 15),
        Some(5_000)
    );
    assert_eq!(
        fee_at_target_sat_kvb(&hold_only, &hold_rates, 100),
        Some(5_000)
    );
    assert_eq!(fee_at_target_sat_kvb(&hold_only, &hold_rates, 20), None);

    let mut prev: Option<u64> = None;
    for target in 1..=1008 {
        if let Some(rate) = fee_at_target_sat_kvb(&depths, &rates, target) {
            if let Some(p) = prev {
                assert!(rate <= p, "target {target} rose above {p} to {rate}");
            }
            prev = Some(rate);
        }
    }
    assert!(prev.is_some());
}
