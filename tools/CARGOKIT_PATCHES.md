# Local Cargokit patches

`packages/zerotier_flutter/cargokit/build_pod.sh`: remove the unconditional environment dump, which can expose CI secrets. Build behavior is otherwise unchanged.
