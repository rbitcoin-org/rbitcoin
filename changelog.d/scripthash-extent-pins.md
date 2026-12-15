Fixed

- **Scripthash extent suffix tests pin the page-count and predecessor cells the unlink walk already reaches.**
  `extent_empty_head_unlink_walks_to_the_predecessor` enters that planner. The new asserts fail when those comparisons or the page arithmetic change.
