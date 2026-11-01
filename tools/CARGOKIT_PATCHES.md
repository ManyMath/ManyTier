# Local Cargokit patches

Applied in order by `tools/cargokit_sync.py` from `tools/cargokit/patches/`;
`tools/cargokit/manifest.json` pins each patch and the resulting files by
SHA-256.

1. `01-windows-symlink-paths.patch`: resolve symlinked paths on Windows
   (`cmake/resolve_symlinks.ps1`) so CMake builds work from symlinked plugin
   directories.
2. `02-gradle-exec-operations.patch`: run the build tool through Gradle's
   `ExecOperations`, as Gradle 9 requires.
3. `03-no-environment-dump.patch`: remove the unconditional environment dump
   from `build_pod.sh`, which can expose CI secrets. Build behavior is
   otherwise unchanged.
