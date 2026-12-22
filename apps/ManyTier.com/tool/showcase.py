#!/usr/bin/env python3
"""Write a product site's showcase, GitHub link and open source band.

The showcase shows the app on each platform it runs on: in the hero, a phone
screenshot over the lower left of a desktop one; in the platforms band, web,
desktop and phone screenshots side by side. Each screenshot is a light and a
dark PNG under assets/shots/, captured by the product's own script, so one
platform can be recaptured without touching the others.

    python3 showcase.py <site-dir>           # rewrite index.html in place
    python3 showcase.py <site-dir> --check   # fail if index.html is stale

<site-dir>/showcase.json:

    {
      "product": "ManyKee",
      "hero": {
        "desktop": {"shot": "desktop", "alt": "..."},
        "phone":   {"shot": "phone", "alt": "..."}
      },
      "platforms": [
        {"platform": "desktop", "shot": "desktop-2", "title": "...", ...},
        {"platform": "phone", "shot": "phone-2", "title": "...", ...},
        {"platform": "web", "shot": "web", "url": "manykee.com/web/",
         "title": "In the browser", "caption": "...", "alt": "..."}
      ]

The band always shows desktop, then phone, then web, whatever the order
in the file.
    }

The hero desktop entry may add "fade": a list of up to three more themes,
such as ["terminal", "night"]. Each names assets/shots/<shot>-<theme>.png,
the same size as the desktop shot, and the hero fades through them over the
light or dark shot with the .theme-fade markup (BRAND.md 4).

<site-dir>/opensource.json lists the libraries the product is built from,
all published as open source:

    {
      "repo": "https://github.com/ManyMath/ManyKee",
      "libraries": [
        {"name": "keepass", "kind": "dart",
         "url": "https://pub.dev/packages/keepass",
         "summary": "Open and edit .kdbx vaults from Dart through the Rust core."},
        {"name": "keepass_cli", "kind": "repo",
         "url": "https://github.com/ManyMath/ManyKee/tree/main/packages/keepass_cli",
         "summary": "List, show, add, edit, move and merge vault entries from a terminal."}
      ]
    }

"kind" is crate, dart, npm, cli (a command-line tool) or repo. Each row shows
the command that fetches the library, derived from its kind when its url is
its registry page: cargo add, dart pub add, npm install, git clone, and for a
cli cargo install, dart pub global activate or npm install -g. An entry may
set "command" to override that, or to "" to show none. From the manifest
showcase.py also writes the header's
GitHub link between <!-- github --> and <!-- /github -->, and the open source
band, a whole <section>, between <!-- opensource --> and <!-- /opensource -->.
A "repo" that names an organisation rather than a repository (the company
page) gets the link and needs no libraries and no band. Either manifest may
be left out, with its markers; showcase.json's format is unchanged.

Between <!-- family --> and <!-- /family --> showcase.py writes the family
list, the <ul class="eco-list"> of the other ManyMath products, from FAMILY
below. The site's own product (named by opensource.json's repo, or else by
showcase.json's product) is left out; the company page lists all five.

Every screenshot links to its light PNG. showcase.py also writes
assets/showcase.js, which opens a clicked screenshot enlarged in a dialog,
in the theme the page is showing; without the script the link opens the
image itself.

index.html carries the markers <!-- showcase:hero --> ... <!-- /showcase:hero -->
and <!-- showcase:platforms --> ... <!-- /showcase:platforms -->; everything
between each pair of markers is replaced. Shot names map to assets/shots/<shot>-light.png and
assets/shots/<shot>-dark.png, which must have the same size.

Copied into each product repository; edit the copy in brand/tool and re-copy.
"""
import html
import json
import re
import struct
import sys
from pathlib import Path

# The platforms band's order, which site.css lays out as columns.
ORDER = ("desktop", "phone", "web")

# Width / height of each platform's screenshots, with a little tolerance.
ASPECT = {"desktop": 1.6, "web": 1.6, "phone": 390 / 844}


def png_size(path: Path) -> tuple[int, int]:
    data = path.read_bytes()[:24]
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise SystemExit(f"{path} is not a PNG")
    return struct.unpack(">II", data[16:24])


def shot(site: Path, name: str, platform: str) -> tuple[int, int]:
    sizes = set()
    for theme in ("light", "dark"):
        p = site / "assets" / "shots" / f"{name}-{theme}.png"
        if not p.is_file():
            raise SystemExit(f"missing {p}")
        sizes.add(png_size(p))
    if len(sizes) != 1:
        raise SystemExit(f"{name}: light and dark sizes differ: {sorted(sizes)}")
    w, h = sizes.pop()
    if abs(w / h - ASPECT[platform]) > 0.02:
        raise SystemExit(f"{name}: {w}x{h} is not a {platform} screenshot "
                         f"(expected width/height {ASPECT[platform]:.3f})")
    return w, h


def picture(name: str, w: int, h: int, alt: str, indent: str, priority: bool = False,
            cls: str = "") -> str:
    extra = ' fetchpriority="high"' if priority else ' loading="lazy"'
    klass = f' class="{cls}"' if cls else ""
    return (f'{indent}<picture>\n'
            f'{indent}  <source srcset="/assets/shots/{name}-dark.png" media="(prefers-color-scheme: dark)">\n'
            f'{indent}  <img{klass} src="/assets/shots/{name}-light.png" alt="{html.escape(alt, quote=True)}" '
            f'width="{w}" height="{h}"{extra}>\n'
            f'{indent}</picture>')


ZOOM_JS = """\
// Opens a clicked screenshot enlarged in a dialog. Written by tool/showcase.py.
(() => {
  let dialog;
  const open = (link) => {
    if (!dialog) {
      dialog = document.createElement('dialog');
      dialog.className = 'zoom';
      dialog.addEventListener('click', () => dialog.close());
      document.body.append(dialog);
    }
    const picture = link.querySelector('picture').cloneNode(true);
    const img = picture.querySelector('img');
    img.removeAttribute('loading');
    img.removeAttribute('fetchpriority');
    img.removeAttribute('class');
    const close = document.createElement('button');
    close.type = 'button';
    close.textContent = 'Close';
    dialog.setAttribute('aria-label', img.alt);
    dialog.replaceChildren(picture, close);
    dialog.showModal();
    close.focus();
  };
  document.addEventListener('click', (event) => {
    const link = event.target.closest('a.shot');
    if (!link || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    if (typeof HTMLDialogElement !== 'function') return;
    event.preventDefault();
    open(link);
  });
})();
"""

# Seconds into the 16-second .theme-fade cycle at which each extra theme
# starts to fade in; each holds for three seconds, as in site.css.
FADE_DELAYS = (3, 7, 11)


def fade(site: Path, name: str, themes: list, w: int, h: int, alt: str, indent: str) -> list[str]:
    """The desktop shot with extra themes fading over it in turn."""
    if not 1 <= len(themes) <= len(FADE_DELAYS):
        raise SystemExit(f"{name}: fade takes 1 to {len(FADE_DELAYS)} themes")
    out = [f'{indent}<div class="theme-fade">',
           picture(name, w, h, alt, indent + "  ", priority=True, cls="base")]
    for theme, delay in zip(themes, FADE_DELAYS):
        if theme in ("light", "dark"):
            raise SystemExit(f"{name}: fade lists extra themes, not {theme}")
        p = site / "assets" / "shots" / f"{name}-{theme}.png"
        if not p.is_file():
            raise SystemExit(f"missing {p}")
        if png_size(p) != (w, h):
            raise SystemExit(f"{p.name}: {png_size(p)} differs from {name} ({w}, {h})")
        out.append(f'{indent}  <img src="/assets/shots/{name}-{theme}.png" alt="" '
                   f'width="{w}" height="{h}" style="animation-delay: {delay}s">')
    out.append(f'{indent}</div>')
    return out


def link(name: str, cls: str) -> str:
    return f'<a class="{cls}" href="/assets/shots/{name}-light.png" title="Enlarge">'


def hero(site: Path, cfg: dict) -> str:
    d, p = cfg["hero"]["desktop"], cfg["hero"]["phone"]
    dw, dh = shot(site, d["shot"], "desktop")
    pw, ph = shot(site, p["shot"], "phone")
    i = " " * 8
    if d.get("fade"):
        desktop = fade(site, d["shot"], d["fade"], dw, dh, d["alt"], i + "    ")
    else:
        desktop = [picture(d["shot"], dw, dh, d["alt"], i + "    ", priority=True)]
    return "\n".join([
        f'{i}<figure class="showcase" aria-label="{html.escape(cfg["product"])} on desktop and phone">',
        f'{i}  {link(d["shot"], "shot shot-desktop")}',
        *desktop,
        f'{i}  </a>',
        f'{i}  {link(p["shot"], "shot shot-phone phone")}',
        picture(p["shot"], pw, ph, p["alt"], i + "    "),
        f'{i}  </a>',
        f'{i}</figure>',
        f'{i}<script src="/assets/showcase.js" defer></script>',
    ])


def platforms(site: Path, cfg: dict) -> str:
    i = " " * 8
    out = [f'{i}<div class="platforms">']
    entries = sorted(cfg["platforms"], key=lambda e: ORDER.index(e["platform"]))
    if [e["platform"] for e in entries] != list(ORDER):
        raise SystemExit(f"platforms needs one each of {', '.join(ORDER)}")
    for entry in entries:
        kind = entry["platform"]
        w, h = shot(site, entry["shot"], kind)
        out.append(f'{i}  <figure class="platform platform-{kind}">')
        frame = {"web": "browser", "phone": "phone"}.get(kind, "frame")
        out.append(f'{i}    {link(entry["shot"], "shot " + frame)}')
        if kind == "web":
            out.append(f'{i}      <span class="browser-bar"><span>{html.escape(entry["url"])}</span></span>')
        out.append(picture(entry["shot"], w, h, entry["alt"], i + "      "))
        out.append(f'{i}    </a>')
        out.append(f'{i}    <figcaption><strong>{html.escape(entry["title"])}.</strong> '
                   f'{html.escape(entry["caption"])}</figcaption>')
        out.append(f'{i}  </figure>')
    out.append(f'{i}</div>')
    return "\n".join(out)


def markers(name: str) -> re.Pattern:
    return re.compile(rf"([ \t]*)(<!-- {name} -->).*?(\n[ \t]*<!-- /{name} -->)", re.S)


def has_markers(page: str, name: str) -> bool:
    return bool(markers(name).search(page))


def replace(page: str, name: str, body) -> str:
    """Replace what lies between <!-- name --> and <!-- /name -->.

    body is the new markup, or a function of the opening marker's indent
    that returns it."""
    pattern = markers(name)
    m = pattern.search(page)
    if not m:
        raise SystemExit(f"index.html has no <!-- {name} --> markers")
    text = body(m.group(1)) if callable(body) else body
    return page[:m.start()] + m.group(1) + m.group(2) + "\n" + text + m.group(3) + page[m.end():]


# The GitHub mark (Octicons mark-github, 16px), one colour.
GITHUB_MARK = ('<svg class="github-mark" viewBox="0 0 16 16" width="16" height="16" '
               'aria-hidden="true" focusable="false"><path fill="currentColor" d="M8 0c4.42 0 8 '
               '3.58 8 8a8.013 8.013 0 0 1-5.45 7.59c-.4.08-.55-.17-.55-.38 0-.27.01-1.13.01-2.2 '
               '0-.75-.25-1.23-.54-1.48 1.78-.2 3.65-.88 3.65-3.95 0-.88-.31-1.59-.82-2.15.08-.2.36-'
               '1.02-.08-2.12 0 0-.67-.22-2.2.82-.64-.18-1.32-.27-2-.27-.68 0-1.36.09-2 .27-1.53-1.03-'
               '2.2-.82-2.2-.82-.44 1.1-.16 1.92-.08 2.12-.51.56-.82 1.28-.82 2.15 0 3.06 1.86 3.75 '
               '3.64 3.95-.23.2-.44.55-.51 1.07-.46.21-1.61.55-2.33-.66-.15-.24-.6-.83-1.23-.82-.67.01-'
               '.27.38.01.53.34.19.73.9.82 1.13.16.45.68 1.31 2.69.94 0 .67.01 1.3.01 1.49 0 .21-.15.45-'
               '.55.38A7.995 7.995 0 0 1 0 8c0-4.42 3.58-8 8-8Z"/></svg>')

GITHUB_PREFIX = "https://github.com/"

# What each kind of library is called, and for each registry page it may
# link to, the command that fetches it. A command is derived only when the
# library's url is that registry page, so it is never a guess; an entry's own
# "command" overrides it.
CRATES, PUB, NPM = ("https://crates.io/crates/{name}", "https://pub.dev/packages/{name}",
                    "https://www.npmjs.com/package/{name}")
KINDS = {
    "crate": ("Rust crate", {CRATES: "cargo add {name}"}),
    "dart": ("Dart package", {PUB: "dart pub add {name}"}),
    "npm": ("npm package", {NPM: "npm install {name}"}),
    "cli": ("Command-line tool", {CRATES: "cargo install {name}", PUB: "dart pub global activate {name}",
                                  NPM: "npm install -g {name}"}),
    "repo": ("Repository", {}),
}


def fetch_command(lib: dict) -> str | None:
    if "command" in lib:
        if not isinstance(lib["command"], str):
            raise SystemExit(f"opensource.json: {lib['name']}: command must be a string")
        return lib["command"] or None
    url = lib["url"].rstrip("/")
    if lib["kind"] == "repo":
        if re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+", url):
            return f"git clone {url}"
        return None
    for page, command in KINDS[lib["kind"]][1].items():
        if url == page.format(name=lib["name"]):
            return command.format(name=lib["name"])
    return None


def repo_path(cfg: dict) -> list[str]:
    repo = cfg.get("repo", "")
    parts = repo[len(GITHUB_PREFIX):].strip("/").split("/") if repo.startswith(GITHUB_PREFIX) else []
    if not 1 <= len(parts) <= 2 or not all(parts):
        raise SystemExit(f"opensource.json: repo must be a {GITHUB_PREFIX}<owner>[/<repo>] address, not {repo!r}")
    return parts


def github(cfg: dict, indent: str) -> str:
    """The header's link to the repository: a static link, no star count."""
    parts = repo_path(cfg)
    label = "Star on GitHub" if len(parts) == 2 else f"{parts[0]} on GitHub"
    return (f'{indent}<a class="github" href="{html.escape(cfg["repo"], quote=True)}">'
            f'{GITHUB_MARK}<span>{label}</span></a>')


def opensource(cfg: dict, indent: str) -> str:
    """The open source band: the product's repository and each library."""
    parts = repo_path(cfg)
    if len(parts) != 2:
        raise SystemExit("opensource.json: the open source band needs a repository, not an organisation")
    libraries = cfg.get("libraries") or []
    if not libraries:
        raise SystemExit("opensource.json lists no libraries")
    product = parts[1]
    i = indent
    e = lambda text: html.escape(text, quote=True)
    out = [
        f'{i}<section class="band band-stage" id="opensource" aria-labelledby="opensource-title">',
        f'{i}  <div class="wrap">',
        f'{i}    <h2 id="opensource-title">Open source</h2>',
        f'{i}    <p class="lede">{e(product)} and every library it is built from are open source.</p>',
        f'{i}    <p class="oss-repo"><a href="{e(cfg["repo"])}">github.com/{e("/".join(parts))}</a></p>',
        f'{i}    <ul class="oss-list">',
    ]
    for lib in libraries:
        missing = [k for k in ("name", "kind", "url", "summary") if not lib.get(k)]
        if missing:
            raise SystemExit(f"opensource.json: library {lib.get('name', '?')!r} lacks {', '.join(missing)}")
        if lib["kind"] not in KINDS:
            raise SystemExit(f"opensource.json: {lib['name']}: kind must be one of {', '.join(KINDS)}")
        if not lib["url"].startswith("https://"):
            raise SystemExit(f"opensource.json: {lib['name']}: url must start with https://")
        command = fetch_command(lib)
        out += [
            f'{i}      <li>',
            f'{i}        <h3><a href="{e(lib["url"])}">{e(lib["name"])}</a></h3>',
            f'{i}        <p class="oss-kind">{KINDS[lib["kind"]][0]}</p>',
            f'{i}        <p class="oss-summary">{e(lib["summary"])}</p>',
            *([f'{i}        <code>{e(command)}</code>'] if command else []),
            f'{i}      </li>',
        ]
    out += [f'{i}    </ul>', f'{i}  </div>', f'{i}</section>']
    return "\n".join(out)


# The family list (BRAND.md 5): every ManyMath product, in this order, with
# its canonical line. A product's site leaves itself out. build_sites.py uses
# the same lines for the social cards.
FAMILY = (
    ("ManyMath", "manymath", "https://manymath.com/", "A LaTeX editor with a live preview."),
    ("ManyMatrix", "manymatrix", "https://manymatrix.com/", "A multi-account Matrix client."),
    ("ManyKee", "manykee", "https://manykee.com/",
     "A KeePass client for shared vaults."),
    ("ManyType", "manytype", "https://manytype.com/", "An Anytype-compatible server and multi-account client."),
    ("ManyTier", "manytier", "https://manytier.com/", "A ZeroTier client and controller."),
)
# The company page shares manymath.com with the ManyMath site, so from there
# ManyMath's row opens the editor.
COMPANY_MANYMATH_URL = "https://manymath.com/edit/"


def family(product: str | None, indent: str) -> str:
    """The family list, leaving out product; None (the company page) lists all."""
    names = [name for name, *_ in FAMILY]
    if product is not None and product not in names:
        raise SystemExit(f"{product} is not a ManyMath product ({', '.join(names)})")
    i = indent
    out = [f'{i}<ul class="eco-list">']
    for name, slug, url, line in FAMILY:
        if name == product:
            continue
        if product is None and slug == "manymath":
            url = COMPANY_MANYMATH_URL
        out += [
            f'{i}  <li>',
            f'{i}    <img src="/assets/brand/marks/{slug}.svg" alt="" width="28" height="28">',
            f'{i}    <h3><a href="{url}">{name}</a></h3>',
            f'{i}    <p>{line}</p>',
            f'{i}  </li>',
        ]
    out.append(f'{i}</ul>')
    return "\n".join(out)


def main() -> None:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 1:
        raise SystemExit(__doc__)
    site = Path(args[0])
    index = site / "index.html"
    page = index.read_text()
    new = page
    shots, libs = site / "showcase.json", site / "opensource.json"
    if not shots.is_file() and not libs.is_file():
        raise SystemExit(f"{site} has neither showcase.json nor opensource.json")
    product = None
    if shots.is_file():
        cfg = json.loads(shots.read_text())
        product = cfg.get("product")
        new = replace(new, "showcase:hero", hero(site, cfg))
        if cfg.get("platforms"):
            new = replace(new, "showcase:platforms", platforms(site, cfg))
    elif "<!-- showcase:" in page:
        raise SystemExit(f"index.html has showcase markers but {shots} is missing")
    if libs.is_file():
        cfg = json.loads(libs.read_text())
        parts = repo_path(cfg)
        if len(parts) == 2:
            product = parts[1]
        new = replace(new, "github", lambda indent: github(cfg, indent))
        if cfg.get("libraries") or has_markers(new, "opensource"):
            new = replace(new, "opensource", lambda indent: opensource(cfg, indent))
    elif has_markers(page, "github") or has_markers(page, "opensource"):
        raise SystemExit(f"index.html has github or opensource markers but {libs} is missing")
    if has_markers(new, "family"):
        new = replace(new, "family", lambda indent: family(product, indent))
    script = site / "assets" / "showcase.js"
    if "--check" in sys.argv:
        if new != page:
            raise SystemExit(f"{index} is out of date; run showcase.py {site}")
        if shots.is_file() and (not script.is_file() or script.read_text() != ZOOM_JS):
            raise SystemExit(f"{script} is missing or out of date; run showcase.py {site}")
        print(f"showcase: {index} is current")
        return
    index.write_text(new)
    if shots.is_file():
        script.write_text(ZOOM_JS)
    print(f"showcase: wrote {index}")


if __name__ == "__main__":
    main()
