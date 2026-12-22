#!/usr/bin/env bash
# Screenshot the native Linux console for the site showcase. Runs inside
# xvfb-run, started by capture_showcase.sh, which has already written the
# app's preferences (saved connections, token, theme) under each <home>.
#
#   showcase_desktop.sh <manytier_app> <shots-dir> <theme>=<home>...
#
# For each theme, starts the app with HOME=<home> and GDK_SCALE=2 and writes
# <shots-dir>/desktop-<theme>.png (the dashboard) and desktop-2-<theme>.png
# (the dashboard scrolled to the members of "home"), both 1152x720 logical
# pixels at scale 2, so 2304x1440 PNGs.
#
# The X screen must be 2304x1440. There is no window manager, so the app's
# window has no title bar and xdotool can place it at 0,0 and size it to fill
# the screen. The root window is then the app. One wheel step scrolls the
# console 53 logical pixels; SCROLL_STEPS steps bring the controller network
# "home" to the top of the right column with the content capture_showcase.sh
# seeds. Change it if the seeded content or the console's layout changes.
set -euo pipefail

[ $# -ge 3 ] || { echo "usage: $0 <manytier_app> <shots-dir> <theme>=<home>..." >&2; exit 2; }
APP=$1 SHOTS=$2
shift 2
WIDTH=2304 HEIGHT=1440 SCROLL_STEPS=8
app_pid=
trap '[ -z "$app_pid" ] || { kill "$app_pid" 2>/dev/null; wait "$app_pid" 2>/dev/null; } || true' EXIT

frame() { import -window root -strip "png24:$1"; }

# Waits at least <min-seconds>, then until two frames a second apart are the
# same (the console polls the service every 3 s), and writes the last frame.
settle() { # settle <work-dir> <min-seconds> <out.png>
  local work=$1 i diff size
  sleep "$2"
  frame "$work/a.png"
  for i in $(seq 1 30); do
    sleep 1
    frame "$work/b.png"
    diff=$(compare -metric AE "$work/a.png" "$work/b.png" null: 2>&1 || true)
    [ "${diff%% *}" = 0 ] && break
    mv "$work/b.png" "$work/a.png"
  done
  size=$(identify -format '%wx%h' "$work/b.png")
  [ "$size" = "${WIDTH}x$HEIGHT" ] || { echo "frame is $size, not ${WIDTH}x$HEIGHT" >&2; exit 1; }
  mv "$work/b.png" "$3"
}

for spec in "$@"; do
  theme=${spec%%=*} home=${spec#*=}
  mkdir -p "$home/frames"
  # The console also looks for ./manytier-data/authtoken.secret.
  (cd "$home" && HOME="$home" XDG_DATA_HOME="$home/data" XDG_CONFIG_HOME="$home/config" \
    XDG_CACHE_HOME="$home/cache" GDK_BACKEND=x11 GDK_SCALE=2 exec "$APP") >"$home/app.log" 2>&1 &
  app_pid=$!

  wid=$(timeout 30 xdotool search --sync --onlyvisible --pid "$app_pid" | head -n 1)
  [ -n "$wid" ] || { echo "the console window did not appear" >&2; exit 1; }
  xdotool windowmove "$wid" 0 0 windowsize "$wid" "$WIDTH" "$HEIGHT"

  # Three polls so the lists and peer latencies are filled in.
  settle "$home/frames" 9 "$SHOTS/desktop-$theme.png"
  echo "captured desktop-$theme.png"

  # Wheel steps over the right column, then the pointer goes to the empty
  # lower left so no button shows a hover highlight.
  xdotool mousemove $((WIDTH * 3 / 4)) $((HEIGHT / 2))
  xdotool click --repeat "$SCROLL_STEPS" --delay 150 5
  xdotool mousemove 0 $((HEIGHT - 1))
  settle "$home/frames" 2 "$SHOTS/desktop-2-$theme.png"
  echo "captured desktop-2-$theme.png"

  kill "$app_pid"
  wait "$app_pid" 2>/dev/null || true
  app_pid=
done
