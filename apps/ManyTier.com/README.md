# manytier.com

`site/` is the site as it is deployed. There is no build step: upload that
directory.

## Checks

    apps/ManyTier.com/tool/verify_site.sh
    ../brand/tool/lint_site.sh apps/ManyTier.com/site

`verify_site.sh` checks the required files, the font notices (Manrope and
JetBrains Mono), and that `site/index.html` is current
(`tool/showcase.py --check`).

## Screenshots

The hero and the "On desktop, web and phone" band show screenshots from
`site/assets/shots/`, each in a light and a dark version:

| Shot        | Platform                               | View                                        |
| ----------- | -------------------------------------- | ------------------------------------------- |
| `desktop`   | native Linux app, 1152x720 at 2x       | dashboard with networks, peers, controller  |
| `desktop-2` | native Linux app, 1152x720 at 2x       | members of the network "home"               |
| `web`       | web build in Chrome, 1152x720 at 2x    | controller network editor                   |
| `phone`     | web build, 390x844 at 2x, touch        | members of the network "home"               |
| `phone-2`   | web build, 390x844 at 2x, touch        | joined networks                             |

`tool/capture_showcase.sh` makes them all from real consoles talking to a
private set of local `manytier` services with invented networks, members and
peers. Nothing leaves the machine. Build first, from the repository root:

    cargo build --release --locked -p manytier-cli
    python3 tools/zerotier_dart_package.py stage
    (cd apps/ManyTier && flutter build linux --release)
    (cd apps/ManyTier && flutter build web --release --no-web-resources-cdn)

Then capture every platform, or one with `--only` (repeatable):

    NODE_PATH=/path/to/node_modules apps/ManyTier.com/tool/capture_showcase.sh
    NODE_PATH=/path/to/node_modules apps/ManyTier.com/tool/capture_showcase.sh --only phone

and write the markup:

    python3 apps/ManyTier.com/tool/showcase.py apps/ManyTier.com/site

The desktop shots need xvfb-run, xdotool and ImageMagick; the app runs on its
own 2304x1440 X server (`MANYTIER_XVFB_DISPLAY`, default 99) with
`GDK_SCALE=2`. Web and phone need Google
Chrome and Playwright for Node, found through `NODE_PATH`. Ports and the
other settings are listed at the top of the script.

Alt text and captions live in `site/showcase.json`. `tool/showcase.py` also
writes the header's GitHub link and the open source band from
`site/opensource.json`, and the family list from its own table. It is
copied from the brand repository (`brand/tool/showcase.py`); change it there
and copy it again.
