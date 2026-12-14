# Graph Traversal Performance Benchmarks

## Bounded Exploration Safeguards
`GraphTraversalService` enforces:
- `max_depth=5` (or `6` default) BFS reachability pruning before K-shortest enumeration
- `k_per_pair=5` (or `3` default)
- `max_paths_total=50` (or `200` default) hard cap to prevent combinatorial blowup on dense graphs

## Measured Synthetic Benchmarks (`tracemalloc` + `perf_counter`)
*Note: These are synthetic test-graph measurements, not promised production capacity guarantees.*

| Nodes | Edges | Paths Returned | Traversal + Scoring Duration | Peak Traced Memory |
| ---: | ---: | ---: | ---: | ---: |
| 150 | 75 | 5 | 11.30 ms | 0.14 MB |
| 1,000 | 75 | 5 | 10.33 ms | 0.45 MB |
| 10,000 | 75 | 5 | 50.62 ms | 3.84 MB |
