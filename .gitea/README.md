# Private primary validation

`ci.yml` runs ordinary validation on main and maintenance branches. It uses the
`manymath-maintenance-linux-x64` runner, checks the private forge in a shell
preflight, uses provisioned tools, and isolates Cargo registries per job.
Tags/manual dispatch additionally run Docker and build private Linux candidates.
The `dart-package` job verifies the vendored Cargokit against its pinned fork,
tests both Dart packages, builds the `zerotier` and `zerotier_flutter` archives
with pub and runs consumers that depend only on their extractions: a Dart one
with the native library built from the plugin's sources and a live local
`manytier service`, and a fresh Flutter Linux app that bundles the library.
No job publishes a registry package or writes to GitHub.

`interop.yml` is a separate manual privileged lane. Its runner must provide
Shadow, an official-client fixture, network/TUN capabilities and the required
report tools. Requesting the privileged lane with missing prerequisites fails;
it must not count a skipped test as successful interoperability.

Keep the shared host free of SDK installation/default changes and Cargo cache
cleanup actions. See [release preparation](../docs/RELEASING.md) for owner-stage
publication and the distinction between compiled targets and runtime coverage.
