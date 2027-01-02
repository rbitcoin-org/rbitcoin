// Writes linearize_core.txt: each cluster from stdin, then Core's
// linearization of it. Build from Bitcoin Core's `src/` at the commit the
// README names:
//   g++ -std=c++20 -O2 -I. linearize_core.cpp util/feefrac.cpp -o linearize_core
// Input per cluster: `n`, then n lines `fee size nparents parent...`.
// Output: the same lines, then `= optimal position...` with the result of
// `Linearize` under no cost limit, then `PostLinearize`, as txgraph runs them.
#include <cluster_linearize.h>
#include <util/bitset.h>

#include <iostream>

using namespace cluster_linearize;
using Set = BitSet<128>;

int main()
{
    int n;
    while (std::cin >> n) {
        DepGraph<Set> graph;
        std::vector<std::vector<int>> parents(n);
        std::cout << n << '\n';
        for (int i = 0; i < n; ++i) {
            int64_t fee;
            int32_t size;
            int count;
            std::cin >> fee >> size >> count;
            graph.AddTransaction(FeeFrac{fee, size});
            std::cout << fee << ' ' << size << ' ' << count;
            for (int k = 0; k < count; ++k) {
                int p;
                std::cin >> p;
                parents[i].push_back(p);
                std::cout << ' ' << p;
            }
            std::cout << '\n';
        }
        for (int i = 0; i < n; ++i) {
            Set ps;
            for (int p : parents[i]) ps.Set(p);
            graph.AddDependencies(ps, i);
        }
        auto [lin, optimal, cost] = Linearize(graph, ~uint64_t{0}, /*rng_seed=*/1, IndexTxOrder{});
        PostLinearize(graph, lin);
        std::cout << '=' << ' ' << optimal;
        for (auto i : lin) std::cout << ' ' << i;
        std::cout << '\n';
    }
}
