//! `DepGraph::linearize` is what a cluster chunk uses.

use rbitcoin_mempool::linearize::{chunk_feerates, improves_diagram, DepGraph, FeeFrac};

/// Core differential: every cluster in `fixtures/linearize_core.txt` comes
/// out in the order Core's `Linearize` then `PostLinearize` give it, and
/// optimal. Mining and `getmempoolcluster` read this order. The corpus has
/// clusters past one 64-bit word and the example from issue #927.
#[test]
fn linearize_matches_core_on_its_corpus() {
    let text = include_str!("fixtures/linearize_core.txt");
    let mut lines = text.lines();
    let mut clusters = 0;
    while let Some(head) = lines.next() {
        let n: usize = head.parse().expect("cluster size");
        let mut fees = Vec::with_capacity(n);
        let mut parents = Vec::with_capacity(n);
        for _ in 0..n {
            let row: Vec<i64> = lines
                .next()
                .expect("transaction row")
                .split(' ')
                .map(|t| t.parse().expect("number"))
                .collect();
            fees.push(FeeFrac::new(row[0], row[1] as u64));
            parents.push(row[3..].iter().map(|&p| p as usize).collect::<Vec<_>>());
        }
        let want: Vec<usize> = lines
            .next()
            .and_then(|l| l.strip_prefix("= 1 "))
            .expect("Core's optimal order")
            .split(' ')
            .map(|t| t.parse().expect("position"))
            .collect();
        let (got, optimal) = DepGraph::new(fees, &parents).linearize_within(u64::MAX);
        assert!(optimal, "cluster {clusters}: not optimal");
        assert_eq!(got, want, "cluster {clusters}");
        clusters += 1;
    }
    assert_eq!(clusters, 307);
}

/// Core `CompareChunks`: better somewhere, worse nowhere, flat past the end.
#[test]
fn a_diagram_improves_only_when_it_is_nowhere_below() {
    let d = |chunks: &[(i64, u64)]| -> Vec<FeeFrac> {
        chunks.iter().map(|&(f, s)| FeeFrac::new(f, s)).collect()
    };
    let old = d(&[(100, 10), (10, 10)]);
    assert!(!improves_diagram(&old, &old));
    assert!(!improves_diagram(&old, &[]) && improves_diagram(&[], &old));
    assert!(improves_diagram(&old, &d(&[(100, 10), (11, 10)])));
    assert!(!improves_diagram(&d(&[(100, 10), (11, 10)]), &old));
    // The same total in less space, and in more.
    assert!(improves_diagram(&old, &d(&[(110, 11)])));
    assert!(!improves_diagram(&old, &d(&[(110, 21)])));
    // More in total, but the first block earns less, and the other way round.
    assert!(!improves_diagram(&old, &d(&[(500, 100)])));
    assert!(!improves_diagram(&old, &d(&[(105, 10)])));
    // Only a corner of the old diagram is under the new line.
    assert!(improves_diagram(&d(&[(20, 10), (10, 10)]), &d(&[(60, 20)])));
    // Split points of one line do not matter. A negative tail does.
    assert!(!improves_diagram(
        &d(&[(20, 20)]),
        &d(&[(10, 10), (10, 10)])
    ));
    assert!(!improves_diagram(
        &d(&[(10, 10), (10, 10)]),
        &d(&[(20, 20)])
    ));
    assert!(improves_diagram(&d(&[(10, 10), (-1, 10)]), &d(&[(10, 10)])));

    let huge = d(&[(9, u64::MAX), (1, u64::MAX)]);
    assert!(!improves_diagram(&huge, &huge));

    let merged = chunk_feerates(&d(&[(1, 10), (99, 10), (5, 10)]));
    assert_eq!(merged, d(&[(100, 20), (5, 10)]));
}

/// Model check: seeded random clusters against a brute-force optimum, runs
/// cut short by their budget before, while improving and while minimizing,
/// and runs that start from an earlier order. The optimal diagram takes,
/// again and again, the best-feerate set of what is
/// left that holds its own ancestors (smaller first on a tie).
#[test]
fn linearize_reaches_the_optimal_diagram_on_random_clusters() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |bound: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % bound
    };
    // Budgets that stop before any improvement step, then partway.
    const CUTS: [u64; 4] = [300, 1_500, 2_500, 4_000];
    // Runs stopped while minimizing: the diagram is already optimal, the
    // flag is not set.
    let mut minimizing = 0u32;
    for round in 0..400 {
        let n = 6 + next(9) as usize;
        let fees: Vec<FeeFrac> = (0..n)
            .map(|_| FeeFrac::new(next(40) as i64 - 5, 1 + next(4)))
            .collect();
        let parents: Vec<Vec<usize>> = (0..n)
            .map(|i| (0..i).filter(|_| next(4) == 0).collect())
            .collect();
        let graph = DepGraph::new(fees.clone(), &parents);
        let order = graph.linearize();
        let best = optimal_diagram(&fees, &graph);
        let rates =
            |lin: &[usize]| chunk_feerates(&lin.iter().map(|&i| fees[i]).collect::<Vec<_>>());
        // A budget too small to finish still gives every transaction once,
        // parents first, and the same order to each reader of the cluster.
        // A run that says it is optimal has the optimal diagram. Starting
        // from a cut run's order, more work never makes it worse.
        let mut runs = vec![order.clone()];
        for &budget in &CUTS {
            let (lin, optimal) = graph.linearize_within(budget);
            assert_eq!(
                lin,
                graph.linearize_within(budget).0,
                "round {round} budget {budget}"
            );
            let at_best = !improves_diagram(&rates(&lin), &best);
            assert!(
                !optimal || at_best,
                "round {round} budget {budget}: {lin:?}"
            );
            minimizing += u32::from(!optimal && at_best);
            let (again, _, _) = graph.linearize_from(&lin, budget, 0);
            assert!(
                nowhere_below(&rates(&again), &rates(&lin)),
                "round {round} budget {budget}: {again:?} is worse than {lin:?}"
            );
            runs.push(lin);
            runs.push(again);
        }
        // An earlier order with children first is fixed up, then finished.
        let backwards: Vec<usize> = runs[1].iter().rev().copied().collect();
        let (fixed, optimal, _) = graph.linearize_from(&backwards, u64::MAX, 0);
        assert!(optimal, "round {round}");
        assert!(
            !improves_diagram(&rates(&fixed), &best),
            "round {round}: from {backwards:?} got {fixed:?}"
        );
        runs.push(fixed);
        for lin in &runs {
            let mut seen = vec![false; n];
            for &i in lin {
                assert!(
                    parents[i].iter().all(|&p| seen[p]) && !seen[i],
                    "round {round}: {lin:?} puts {i} before a parent or twice"
                );
                seen[i] = true;
            }
            assert!(seen.iter().all(|&s| s), "round {round}: {lin:?}");
        }
        let got = rates(&order);
        assert!(
            !improves_diagram(&got, &best),
            "round {round}: fees {fees:?} parents {parents:?} got {got:?} optimal {best:?}"
        );
    }
    assert!(minimizing > 0, "no run stopped while minimizing");
    // Bigger clusters, past brute force, with budgets past their setup cost
    // that still stop before the improvement phase ends: below what the full
    // run reaches.
    let mut improving = 0u32;
    for round in 0..100 {
        let n = 24 + next(17) as usize;
        let fees: Vec<FeeFrac> = (0..n)
            .map(|_| FeeFrac::new(next(40) as i64 - 5, 1 + next(4)))
            .collect();
        let parents: Vec<Vec<usize>> = (0..n)
            .map(|i| (0..i).filter(|_| next(5) == 0).collect())
            .collect();
        let graph = DepGraph::new(fees.clone(), &parents);
        let rates =
            |lin: &[usize]| chunk_feerates(&lin.iter().map(|&i| fees[i]).collect::<Vec<_>>());
        let (full, optimal) = graph.linearize_within(u64::MAX);
        assert!(optimal, "big round {round}");
        for budget in [5_000, 8_000, 12_000] {
            let (lin, optimal) = graph.linearize_within(budget);
            assert_eq!(lin, graph.linearize_within(budget).0, "big round {round}");
            let mut seen = vec![false; n];
            for &i in &lin {
                assert!(
                    parents[i].iter().all(|&p| seen[p]) && !seen[i],
                    "big round {round}"
                );
                seen[i] = true;
            }
            assert!(seen.iter().all(|&s| s), "big round {round}");
            assert!(
                !optimal || !improves_diagram(&rates(&lin), &rates(&full)),
                "big round {round}"
            );
            improving += u32::from(!optimal && improves_diagram(&rates(&lin), &rates(&full)));
        }
    }
    assert!(improving > 0, "no run stopped while improving");
}

/// Whether diagram `new` is at or above `old` at every size (Core
/// `CompareChunks(new, old) >= 0`): equal passes, crossing does not.
fn nowhere_below(new: &[FeeFrac], old: &[FeeFrac]) -> bool {
    let corners = |d: &[FeeFrac]| {
        let mut at = vec![(0u64, 0i128)];
        for c in d {
            let (s, f) = at[at.len() - 1];
            at.push((s + c.size, f + c.fee));
        }
        at
    };
    let (a, b) = (corners(new), corners(old));
    // The fee of a diagram at size `x`, as (numerator, denominator).
    let fee_at = |d: &[(u64, i128)], x: u64| match d.windows(2).find(|w| x < w[1].0) {
        Some(w) => {
            let span = i128::from(w[1].0 - w[0].0);
            (
                w[0].1 * span + i128::from(x - w[0].0) * (w[1].1 - w[0].1),
                span,
            )
        }
        None => (d[d.len() - 1].1, 1),
    };
    a.iter().chain(&b).all(|&(x, _)| {
        let (n1, d1) = fee_at(&a, x);
        let (n2, d2) = fee_at(&b, x);
        n1 * d2 >= n2 * d1
    })
}

fn optimal_diagram(fees: &[FeeFrac], graph: &DepGraph) -> Vec<FeeFrac> {
    let n = fees.len();
    let anc: Vec<u32> = (0..n)
        .map(|i| graph.ancestor_positions(i).fold(0, |m, a| m | 1 << a))
        .collect();
    let mut left: u32 = (1 << n) - 1;
    let mut out = Vec::new();
    while left != 0 {
        let mut best: Option<(u32, FeeFrac)> = None;
        let mut sub = left;
        while sub != 0 {
            let closed = (0..n).all(|i| sub & 1 << i == 0 || anc[i] & left & !sub == 0);
            if closed {
                let mut f = FeeFrac::default();
                for i in (0..n).filter(|i| sub & 1 << i != 0) {
                    f = FeeFrac {
                        fee: f.fee + fees[i].fee,
                        size: f.size + fees[i].size,
                    };
                }
                if best.is_none_or(|(_, b)| f.rank(&b).is_gt()) {
                    best = Some((sub, f));
                }
            }
            sub = (sub - 1) & left;
        }
        let Some((set, f)) = best else { break };
        out.push(f);
        left &= !set;
    }
    out
}
