# zerotier archive consumer

Copied by `tools/zerotier_dart_package.py verify` next to the extracted pub
archives of `packages/zerotier` and `packages/zerotier_flutter`. The script
writes the pubspec, so this project depends only on the extracted `zerotier`
archive and on pub.dev.

- `test/http_test.dart` drives every `HttpManyTierClient` operation against
  a live `manytier service` that the script starts.
- `test/native_test.dart` loads the library that cargo built from the
  extracted `zerotier_flutter` archive's `rust/` sources and exercises real
  native operations.
- `web/main.dart` must compile with `dart compile js`, showing that the
  browser-safe entry points do not import `dart:ffi` or `dart:io`.
- `test/zerotier_one_test.dart` is a manual probe, not run by the gate. It
  asserts the zerotier-one column of the package compatibility table against
  an official `zerotier-one -U -p<port> <home>` instance; see its header.
