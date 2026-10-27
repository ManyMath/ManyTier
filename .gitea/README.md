# Private primary validation

`ci.yml` runs ordinary validation on main and maintenance branches. It uses the
`manymath-maintenance-linux-x64` runner, checks the private forge in a shell
preflight, uses provisioned tools, and isolates Cargo registries per job.
Tags/manual dispatch additionally run Docker and build private Linux candidates.
The `dart-package` job builds the `zerotier` Dart package archive with pub,
extracts it and runs a consumer that depends only on that extraction, with
the native library built from the archive and a live local `manytier service`.
No job publishes a registry package or writes to GitHub.

`interop.yml` is a separate manual privileged lane. Its runner must provide
Shadow, an official-client fixture, network/TUN capabilities and the required
report tools. Requesting the privileged lane with missing prerequisites fails;
it must not count a skipped test as successful interoperability.

Keep the shared host free of SDK installation/default changes and Cargo cache
cleanup actions. See [release preparation](../docs/RELEASING.md) for owner-stage
publication and the distinction between compiled targets and runtime coverage.
