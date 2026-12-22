#!/usr/bin/env bash
# Capture the site's showcase screenshots of the ManyTier console, from real
# consoles talking to real local services, into site/assets/shots/:
#
#   desktop-light/dark.png    native Linux app, 1152x720 at scale 2: the
#                             dashboard with joined networks, status, peers
#                             and the controller
#   desktop-2-light/dark.png  native Linux app, 1152x720 at scale 2: the
#                             members of the network "home"
#   web-light/dark.png        web build in Chrome, 1152x720 at scale 2: the
#                             controller network editor
#   phone-light/dark.png      web build in Chrome, 390x844 at scale 2, touch:
#                             the members of the network "home", one pending
#   phone-2-light/dark.png    same phone: the networks this node has joined
#
# Usage
#   NODE_PATH=/path/to/node_modules apps/ManyTier.com/tool/capture_showcase.sh \
#     [--only desktop|web|phone]...
# Every platform is captured by default; --only (repeatable) limits the run so
# one platform can be refreshed without touching the others' files. Then run
#   python3 apps/ManyTier.com/tool/showcase.py apps/ManyTier.com/site
#
# What it does
#   1. Starts seven `manytier service` processes on 127.0.0.1, each with a
#      throwaway data directory in a run directory under $TMPDIR:
#        root        root of a private world, and controller of the three
#                    networks nas joins (friends, backups, lab)
#        nas         the node every console talks to; runs with
#                    --controller-mode and hosts home, office and
#                    build-machines
#        laptop, desktop, phone, ci-runner-1   members of nas's networks
#        tablet      asks to join home and is left unauthorized (Pending)
#      Every data directory gets a `planet` file that names only the local
#      root at 127.0.0.1, so no node ever contacts a public root. A service is
#      started only after that file is in place, and the run aborts if its log
#      does not say "loaded planet from native storage".
#   2. Creates the networks and members through the service API, waits until
#      every membership is configured, stops phone and ci-runner-1 (devices
#      that are switched off) and restarts nas, so its peer list holds only
#      what is reachable now: the root, laptop, desktop and tablet.
#   3. desktop: runs the native Linux build under its own Xvfb server
#      (xvfb-run -n $MANYTIER_XVFB_DISPLAY, a 2304x1440 screen) with
#      GDK_SCALE=2 and a throwaway HOME whose saved preferences point the
#      console at nas with its token and pick the theme. showcase_desktop.sh
#      sizes the window to the screen, waits for the dashboard to settle,
#      takes the root window with ImageMagick `import`, scrolls to the members
#      of home and takes it again; once per theme.
#   4. web, phone: serves the Flutter web build on 127.0.0.1 with
#      serve_console.js, which also forwards the API paths to nas and adds the
#      auth token on the server side (the same-origin proxy
#      packages/zerotier/README.md describes under "Browsers"), and runs
#      capture_showcase.js (Playwright, headless Chrome), which blocks every
#      request that leaves 127.0.0.1.
#   5. Stops every process it started. The run directory with the service
#      logs is deleted after a successful run and kept after a failure.
#
# How much fits in each frame depends on the console's layout. If it changes,
# look at the images and adjust the content here or the views in
# capture_showcase.js and showcase_desktop.sh.
#
# Prerequisites
#   - bash, curl, jq, node, Google Chrome, and Playwright for Node. Playwright
#     is not a dependency of this repository: point NODE_PATH at a
#     node_modules directory that contains `playwright`.
#   - For desktop: xvfb-run, xdotool and ImageMagick (import, compare).
#   - No root, no sudo. The services try to create a TUN device when a network
#     configures and fail with "Operation not permitted"; that is expected and
#     nothing is created.
#   - Port 9993 is never used, so a zerotier-one or manytier service already
#     running on the machine is left alone. The ports used are listed below.
#
# Build first, from the repository root
#   cargo build --release --locked -p manytier-cli
#   python3 tools/zerotier_dart_package.py stage      # once, for the native build
#   (cd apps/ManyTier && flutter build linux --release)
#   (cd apps/ManyTier && flutter build web --release --no-web-resources-cdn)
#
# Environment
#   MANYTIER_BIN    the built `manytier` binary
#                   (default: target/release/manytier in this repository)
#   MANYTIER_WEB    the Flutter web build (default: apps/ManyTier/build/web)
#   MANYTIER_LINUX  the native Linux bundle
#                   (default: apps/ManyTier/build/linux/x64/release/bundle)
#   MANYTIER_SHOTS  where the PNGs go (default: apps/ManyTier.com/site/assets/shots)
#   MANYTIER_XVFB_DISPLAY    X display number for the desktop shots (default 99)
#   MANYTIER_WEB_PORT        console port (default 18633)
#   MANYTIER_API_PORT_BASE   node i (root, nas, laptop, desktop, phone,
#   MANYTIER_UDP_PORT_BASE   ci-runner-1, tablet = 1..7) uses API port base + i
#                            and UDP port base + i (defaults 19980 and 29980)
#   MANYTIER_SERVE  set to 1 to bring everything up, print the console URL and
#                   wait instead of taking the screenshots (Ctrl-C stops it)
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/../../.." && pwd)"

usage() { echo "usage: $0 [--only desktop|web|phone]..." >&2; exit 2; }
ONLY=()
while [ $# -gt 0 ]; do
  case "$1" in
    --only)
      [ $# -ge 2 ] || usage
      case "$2" in desktop|web|phone) ONLY+=("$2") ;; *) usage ;; esac
      shift 2
      ;;
    *) usage ;;
  esac
done
[ ${#ONLY[@]} -gt 0 ] || ONLY=(desktop web phone)
wants() { local p; for p in "${ONLY[@]}"; do [ "$p" = "$1" ] && return 0; done; return 1; }

BIN="${MANYTIER_BIN:-$repo_root/target/release/manytier}"
WEB="${MANYTIER_WEB:-$repo_root/apps/ManyTier/build/web}"
LINUX="${MANYTIER_LINUX:-$repo_root/apps/ManyTier/build/linux/x64/release/bundle}"
SHOTS="${MANYTIER_SHOTS:-$repo_root/apps/ManyTier.com/site/assets/shots}"
XVFB_DISPLAY=${MANYTIER_XVFB_DISPLAY:-99}
mkdir -p "$SHOTS"
SHOTS="$(cd "$SHOTS" && pwd)"

WEB_PORT=${MANYTIER_WEB_PORT:-18633}
API_BASE=${MANYTIER_API_PORT_BASE:-19980}
UDP_BASE=${MANYTIER_UDP_PORT_BASE:-29980}
# name:api-port:udp-port; node i (from 1) listens on base + i
NODES=()
i=0
for name in root nas laptop desktop phone ci-runner-1 tablet; do
  i=$((i + 1))
  NODES+=("$name:$((API_BASE + i)):$((UDP_BASE + i))")
done

[ -x "$BIN" ] || { echo "manytier binary not found: $BIN" >&2; exit 1; }
for tool in curl jq; do
  command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 1; }
done
if wants web || wants phone; then
  [ -f "$WEB/main.dart.js" ] || { echo "web build not found: $WEB" >&2; exit 1; }
  command -v node >/dev/null || { echo "missing node" >&2; exit 1; }
fi
if wants desktop; then
  [ -x "$LINUX/manytier_app" ] || { echo "Linux build not found: $LINUX" >&2; exit 1; }
  for tool in xvfb-run xdotool import compare; do
    command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 1; }
  done
fi

RUN="$(mktemp -d "${TMPDIR:-/tmp}/manytier-showcase.XXXXXX")"
declare -A PID_OF=()
cleanup() {
  local status=$?
  for pid in "${PID_OF[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ "$status" = 0 ]; then
    rm -rf "$RUN"
  else
    echo "run directory kept for inspection: $RUN" >&2
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

port_of() { # port_of <name> <api|udp>
  local entry name api udp
  for entry in "${NODES[@]}"; do
    IFS=: read -r name api udp <<<"$entry"
    if [ "$name" = "$1" ]; then
      [ "$2" = api ] && echo "$api" || echo "$udp"
      return
    fi
  done
  return 1
}

api() { # api <node> <method> <path> [json-body]
  local node=$1 method=$2 path=$3 body=${4:-}
  local args=(-sS --fail-with-body --max-time 10 -X "$method"
    -H "X-ZT1-Auth: $(cat "$RUN/$node/authtoken.secret")")
  [ -n "$body" ] && args+=(-H 'content-type: application/json' -d "$body")
  curl "${args[@]}" "http://127.0.0.1:$(port_of "$node" api)$path"
}

echo "run directory: $RUN"

# --- 1. a private world: one local root, no public roots -------------------
mkdir -p "$RUN/root"
(cd "$RUN/root" && "$BIN" identity generate >/dev/null)
"$BIN" moon generate --identity "$RUN/root/identity.secret" \
  --endpoint "127.0.0.1:$(port_of root udp)" --output "$RUN/world.bin" >/dev/null

start_node() { # start_node <name> [extra service flags]
  local name=$1 i
  shift
  mkdir -p "$RUN/$name"
  # The service reads {data-dir}/planet in place of its embedded public planet.
  cp "$RUN/world.bin" "$RUN/$name/planet"
  [ -s "$RUN/$name/planet" ] || { echo "no planet for $name" >&2; exit 1; }
  "$BIN" service --data-dir "$RUN/$name" --api-port "$(port_of "$name" api)" \
    --udp-port "$(port_of "$name" udp)" "$@" >>"$RUN/$name.log" 2>&1 &
  PID_OF[$name]=$!
  for i in $(seq 1 100); do
    if [ -s "$RUN/$name/authtoken.secret" ] && api "$name" GET /status >/dev/null 2>&1; then break; fi
    sleep 0.2
  done
  api "$name" GET /status >/dev/null
  grep -q "loaded planet from native storage" "$RUN/$name.log" \
    || { echo "$name did not load the local planet" >&2; exit 1; }
  if grep -q "using embedded default planet" "$RUN/$name.log"; then
    echo "$name fell back to the public planet" >&2
    exit 1
  fi
}

stop_node() { # stop_node <name>
  kill "${PID_OF[$1]}"
  wait "${PID_OF[$1]}" 2>/dev/null || true
  unset "PID_OF[$1]"
}

start_node root --controller-mode
start_node nas --controller-mode
for name in laptop desktop phone ci-runner-1 tablet; do start_node "$name"; done
sleep 3 # let every node finish HELLO with the root

addr() { api "$1" GET /status | jq -r .address; }
ROOT_ADDR=$(addr root)
NAS_ADDR=$(addr nas)
TABLET_ADDR=$(addr tablet)
echo "root $ROOT_ADDR, nas $NAS_ADDR"

join() { # join <node> <controller-node> <network-id> <member-name> [address]
  local node=$1 controller=$2 nwid=$3 name=$4 ip=${5:-} member
  member=$(addr "$node")
  api "$controller" POST "/controller/network/$nwid/member/$member" \
    "$(jq -nc --arg n "$name" --arg ip "$ip" \
      '{authorized: true, name: $n} + (if $ip == "" then {} else {ipAssignments: [$ip]} end)')" >/dev/null
  api "$node" POST "/network/$nwid" >/dev/null
}

# --- 2a. networks hosted by nas, shown in the console's Controller section --
# Created unnamed, then named in the order the API lists them, so "home" is
# the first entry whatever random IDs the controller picked. Each has a
# managed route and an address pool for new members; the members below get
# fixed addresses.
for i in 1 2 3; do
  api nas POST "/controller/network/${NAS_ADDR}______" '{"private":true}' >/dev/null
done
mapfile -t HOSTED < <(api nas GET /controller/network | jq -r '.[]')
NAMES=(home office build-machines)
for i in 0 1 2; do
  api nas POST "/controller/network/${HOSTED[$i]}" "$(jq -nc --arg n "${NAMES[$i]}" --arg p "10.60.$((i + 1))" '{
    name: $n, v4AssignMode: {zt: true},
    ipAssignmentPools: [{ipRangeStart: ($p + ".100"), ipRangeEnd: ($p + ".200")}],
    routes: [{target: ($p + ".0/24"), via: null}]}')" >/dev/null
done
HOME_NW=${HOSTED[0]} OFFICE_NW=${HOSTED[1]} BUILD_NW=${HOSTED[2]}

join laptop nas "$HOME_NW" laptop 10.60.1.10
join phone nas "$HOME_NW" phone 10.60.1.11
join desktop nas "$HOME_NW" desktop 10.60.1.12
join laptop nas "$OFFICE_NW" laptop 10.60.2.10
join desktop nas "$OFFICE_NW" desktop 10.60.2.11
join ci-runner-1 nas "$BUILD_NW" ci-runner-1 10.60.3.10
join desktop nas "$BUILD_NW" desktop 10.60.3.11
# The tablet asks to join home and nobody has authorized it yet.
api tablet POST "/network/$HOME_NW" >/dev/null

# --- 2b. networks nas itself joins, shown in the console's Networks list ----
# Hosted by the local root, which hands out addresses from a pool, so the
# console shows networks from another controller next to the ones nas hosts.
JOINED=()
i=0
for name in friends backups lab; do
  i=$((i + 1))
  JOINED+=("$(api root POST "/controller/network/${ROOT_ADDR}______" "$(jq -nc --arg n "$name" --arg p "10.70.$i" '{
    name: $n, private: true, v4AssignMode: {zt: true},
    ipAssignmentPools: [{ipRangeStart: ($p + ".10"), ipRangeEnd: ($p + ".250")}],
    routes: [{target: ($p + ".0/24"), via: null}]}')" | jq -r .id)")
done
for nwid in "${JOINED[@]}"; do join nas root "$nwid" nas; done

# --- wait until every membership is configured -----------------------------
all_ok() { # all_ok <node> <expected-count>
  [ "$(api "$1" GET /network | jq '[.[] | select(.status == "OK")] | length')" = "$2" ]
}
tablet_pending() {
  api nas GET "/controller/network/$HOME_NW/member" | jq -e --arg a "$TABLET_ADDR" 'has($a)' >/dev/null
}
# A join request sent before the session with the controller is up is dropped,
# and the next periodic retry is slow, so the wait loops ask again.
ask_again() { # ask_again [online-only]
  local nwid
  for nwid in "${JOINED[@]}"; do api nas POST "/network/$nwid" >/dev/null; done
  for nwid in "$HOME_NW" "$OFFICE_NW"; do api laptop POST "/network/$nwid" >/dev/null; done
  for nwid in "${HOSTED[@]}"; do api desktop POST "/network/$nwid" >/dev/null; done
  api tablet POST "/network/$HOME_NW" >/dev/null
  [ "${1:-}" = online-only ] && return
  api phone POST "/network/$HOME_NW" >/dev/null
  api ci-runner-1 POST "/network/$BUILD_NW" >/dev/null
}
everyone_ok() {
  all_ok nas 3 && all_ok laptop 2 && all_ok desktop 3 && all_ok phone 1 && all_ok ci-runner-1 1 \
    && tablet_pending
}
for attempt in $(seq 1 40); do
  if everyone_ok; then break; fi
  if [ $((attempt % 5)) = 0 ]; then ask_again; fi
  sleep 1
done
everyone_ok || { echo "memberships did not reach OK" >&2; exit 1; }

# --- 2c. switch two devices off; nas forgets peers it can no longer see -----
stop_node phone
stop_node ci-runner-1
stop_node nas
start_node nas --controller-mode
nas_settled() {
  all_ok nas 3 \
    && [ "$(api nas GET /peer | jq -c '[.[] | select(.latency >= 0 and .latency < 20) | .role] | sort')" = '["LEAF","LEAF","LEAF","ROOT"]' ] \
    && [ "$(api nas GET /peer | jq length)" = 4 ]
}
for attempt in $(seq 1 60); do
  if nas_settled; then break; fi
  if [ $((attempt % 5)) = 0 ]; then ask_again online-only; fi
  sleep 1
done
nas_settled || {
  echo "nas did not settle with the root, laptop, desktop and tablet as peers" >&2
  api nas GET /peer >&2
  exit 1
}

echo "nas joined:"
api nas GET /network | jq -c '.[] | {id, status, assignedAddresses}'
echo "nas hosts:"
for nwid in "${HOSTED[@]}"; do
  api nas GET "/controller/network/$nwid" | jq -c '{id, name}'
  for member in $(api nas GET "/controller/network/$nwid/member" | jq -r 'keys[]'); do
    api nas GET "/controller/network/$nwid/member/$member" | jq -c '{id, name, authorized, ipAssignments}'
  done
done
echo "nas peers:"
api nas GET /peer | jq -c '.[] | {address, role, latency, paths: [.paths[].address]}'

# --- 3. desktop: the native Linux app under its own X server ----------------
if wants desktop && [ "${MANYTIER_SERVE:-}" != 1 ]; then
  sessions=()
  for theme in light dark; do
    # A throwaway HOME. shared_preferences on Linux keeps its values in
    # $XDG_DATA_HOME/<application id>/shared_preferences.json, keys prefixed
    # "flutter.". The saved connection points at nas with its token.
    home="$RUN/app-$theme"
    mkdir -p "$home/data/com.manytier.manytier_app" "$home/config" "$home/cache"
    jq -n --arg port "$(port_of nas api)" --arg token "$(cat "$RUN/nas/authtoken.secret")" --arg theme "$theme" '{
      "flutter.manytier.connections": ([
        {id: "nas", label: "NAS", host: "127.0.0.1", port: ($port | tonumber), manualToken: $token}
      ] | tojson),
      "flutter.manytier.connections.activeId": "nas",
      "flutter.manytier.themeMode": $theme
    }' >"$home/data/com.manytier.manytier_app/shared_preferences.json"
    sessions+=("$theme=$home")
  done
  xvfb-run -n "$XVFB_DISPLAY" -s "-screen 0 2304x1440x24" \
    "$script_dir/showcase_desktop.sh" "$LINUX/manytier_app" "$SHOTS" "${sessions[@]}" \
    >"$RUN/xvfb.log" 2>&1 &
  PID_OF[xvfb]=$!
  wait "${PID_OF[xvfb]}" || { cat "$RUN/xvfb.log" >&2; exit 1; }
  unset "PID_OF[xvfb]"
  cat "$RUN/xvfb.log"
fi

# --- 4. web and phone: the web build in Chrome, same origin as the API ------
if wants web || wants phone || [ "${MANYTIER_SERVE:-}" = 1 ]; then
  node "$script_dir/serve_console.js" "$WEB" "$WEB_PORT" "$(port_of nas api)" "$RUN/nas/authtoken.secret" \
    >"$RUN/serve.log" 2>&1 &
  PID_OF[serve]=$!
  for i in $(seq 1 50); do
    curl -s -o /dev/null "http://127.0.0.1:$WEB_PORT/index.html" && break
    sleep 0.2
  done

  if [ "${MANYTIER_SERVE:-}" = 1 ]; then
    echo "console: http://127.0.0.1:$WEB_PORT (run directory $RUN). Ctrl-C to stop."
    sleep infinity &
    PID_OF[sleep]=$!
    wait "${PID_OF[sleep]}"
    exit 0
  fi

  browser=()
  wants web && browser+=(web)
  wants phone && browser+=(phone)
  node "$script_dir/capture_showcase.js" "http://127.0.0.1:$WEB_PORT" "$SHOTS" "${browser[@]}"
fi
echo "done: $SHOTS"
