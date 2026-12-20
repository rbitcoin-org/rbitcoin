Fixed

- **Scripthash materialize tests pin the chunk split and the extract
  worker count the nightly mutants left open.** A span past one chunk,
  and the live worker count. The phase mark, key hasher, spill parser,
  and post spill stay pinned by the tests already on master.
