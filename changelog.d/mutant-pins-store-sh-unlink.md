Fixed

- **Scripthash unlink tests pin the slab free and the page-math edges the
  nightly mutants left open.** A none undo word, a slab returned to the
  freelist, and a failed free that stays queued. The extent recount,
  predecessor, suffix planner, undo bounds, and alloc prefix stay pinned
  by the tests already on master.
