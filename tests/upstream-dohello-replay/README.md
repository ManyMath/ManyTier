# Offline HELLO replay diagnostics

This optional harness replays existing `tx-hello-*.bin` captures through the
upstream ZeroTierOne HELLO handler. It is not a normal ManyTier build or a
protocol compatibility gate. The Makefile documents the upstream source and
build prerequisites; inspect those before building the diagnostic binary.

Run with a previously collected local capture directory:

```sh
DUMP_DIR=/absolute/path/to/udp-dumps bash tests/upstream-dohello-replay/run.sh
```

`DUMP_DIR` is mandatory. `HARNESS` may select an alternate compiled replay
binary; its default is `tests/upstream-dohello-replay/replay`. ManyTier service
runs with `MANYTIER_DUMP_UDP=1` write captures under `<data-dir>/udp-dumps`.
Treat captures as private diagnostic evidence. A successful replay does not
establish a live network join or packet delivery. Historical operator notes
remain preserved on the `docs-fixes` branch; no hosted validation or public
publication is performed by this diagnostic runner.
