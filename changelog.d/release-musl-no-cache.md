Security

- **Linux release binaries no longer build on a cached Nix store.** The musl
  job in `release.yml` restored `/nix/store` paths from the GitHub Actions
  cache, which any code running in a `master` workflow could write. It now
  builds from the pinned inputs, as the Windows and Darwin jobs do. #2875.
