# zerotier_flutter example

Creates an embedded ZeroTier node with a throwaway identity from the native
library that `zerotier_flutter` builds and bundles, and shows its address
and the bootstrap datagrams it would send. Nothing is sent and nothing is
stored.

    flutter run
    flutter test integration_test

The example resolves through the ManyTier repository's pub workspace
(`resolution: workspace`); run it from a checkout of that repository.
