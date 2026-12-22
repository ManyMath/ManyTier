// Screenshot the ManyTier web console for the site showcase, in its light and
// dark themes.
//
// Run through capture_showcase.sh, which starts the local services and
// serve_console.js first. Direct use:
//   NODE_PATH=/path/to/node_modules node capture_showcase.js <base-url> <out-dir> [web] [phone]
// <base-url> must serve the Flutter web build and the service API on one
// origin (serve_console.js does). Needs Playwright for Node, found through
// NODE_PATH, and Google Chrome.
//
//   web    1152x720 at scale 2: the controller network editor for "home"
//          -> web-light.png, web-dark.png
//   phone  390x844 at scale 2, touch: the networks this node joined
//          -> phone-2-*.png; the members of "home" -> phone-*.png
//
// Every request that leaves the console's origin is blocked. The console
// follows the system colour scheme, so each dark image is the same page after
// the emulated scheme flips; API polls are held back between the two shots so
// both show the same data. Buttons and headings are found through the
// console's accessibility tree, which Flutter builds once asked to.
const { chromium } = require("playwright");
const path = require("path");

const BASE = (process.argv[2] || "http://127.0.0.1:18633").replace(/\/$/, "");
const OUT = process.argv[3] || ".";
const PLATFORMS = process.argv.slice(4).length ? process.argv.slice(4) : ["web", "phone"];
const PEER_POLLS_BEFORE_SHOT = 3; // 3 s apart; lets the lists and latencies settle

const VIEWPORTS = {
  web: { viewport: { width: 1152, height: 720 }, deviceScaleFactor: 2 },
  phone: { viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true },
};

async function openConsole(browser, platform) {
  const origin = new URL(BASE);
  const context = await browser.newContext({ ...VIEWPORTS[platform], colorScheme: "light" });

  // A saved connection that points at this origin, as if the user had added
  // it in the Connections dialog. Without it the console polls its default,
  // 127.0.0.1:9993. No token is stored: serve_console.js adds it on the
  // server side.
  await context.addInitScript(
    ({ host, port }) => {
      const connections = [{ id: "nas", label: "NAS", host, port, manualToken: null }];
      localStorage.setItem("flutter.manytier.connections", JSON.stringify(JSON.stringify(connections)));
      localStorage.setItem("flutter.manytier.connections.activeId", JSON.stringify("nas"));
    },
    { host: origin.hostname, port: Number(origin.port) },
  );

  const state = { hold: null, release: null, peerPolls: 0, blocked: [] };
  await context.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    if (url.origin === origin.origin) {
      if (state.hold && /^\/(status|peer|network|moon|controller)/.test(url.pathname)) await state.hold;
      return route.continue().catch(() => {});
    }
    state.blocked.push(url.href);
    return route.abort();
  });

  const page = await context.newPage();
  page.on("console", (msg) => {
    if (msg.type() === "error") console.log(`[${platform} page error] ${msg.text()}`);
  });
  page.on("response", (res) => {
    const url = new URL(res.url());
    if (url.origin === origin.origin && url.pathname === "/peer" && res.ok()) state.peerPolls += 1;
  });

  await page.goto(`${BASE}/`, { waitUntil: "load" });
  await page.waitForSelector("flutter-view", { timeout: 30000 });
  const deadline = Date.now() + 90000;
  while (state.peerPolls < PEER_POLLS_BEFORE_SHOT) {
    if (Date.now() > deadline) throw new Error(`only ${state.peerPolls} successful /peer polls; is the service up?`);
    await page.waitForTimeout(250);
  }
  // Ask Flutter for its accessibility tree, so controls can be found by name.
  await page.locator("flt-semantics-placeholder").dispatchEvent("click");
  await page.waitForSelector("flt-semantics", { state: "attached", timeout: 10000 });
  await page.waitForTimeout(600); // let the last poll paint
  return { context, page, state };
}

// Light and dark screenshots of what is on screen now, an open dialog
// included: it follows the theme like the page under it.
async function shoot(page, state, name) {
  state.hold = new Promise((resolve) => (state.release = resolve));
  for (const scheme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme: scheme });
    await page.waitForTimeout(900);
    await page.screenshot({ path: path.join(OUT, `${name}-${scheme}.png`) });
  }
  await page.emulateMedia({ colorScheme: "light" });
  state.release();
  state.hold = null;
  console.log(`captured ${name}-light.png and ${name}-dark.png`);
}

// Scrolls the console until `locator` sits `top` CSS pixels below the top of
// the viewport. How far a wheel step scrolls depends on the device scale, so
// the ratio is measured on the way.
async function scrollTo(page, locator, top) {
  const { width, height } = page.viewportSize();
  const y = async () => {
    const box = await locator.boundingBox();
    if (!box) throw new Error("scroll target is not in the accessibility tree");
    return box.y;
  };
  await page.mouse.move(width / 2, height / 2);
  let ratio = 1;
  for (let i = 0; i < 20; i++) {
    const before = await y();
    const delta = before - top;
    if (Math.abs(delta) < 1) return;
    await page.mouse.wheel(0, delta * ratio);
    await page.waitForTimeout(500);
    const moved = before - (await y());
    if (Math.abs(moved) > 0.5) ratio = Math.abs((delta * ratio) / moved);
  }
  throw new Error("could not scroll the target into place");
}

const views = {
  async web(page, state) {
    // The first Edit button belongs to the first controller network, "home".
    await page.getByRole("button", { name: "Edit", exact: true }).first().click();
    await page.getByText("Edit controller network").waitFor();
    await page.mouse.move(0, page.viewportSize().height - 1); // no hover highlight on the dialog
    await page.waitForTimeout(800);
    await shoot(page, state, "web");
  },
  async phone(page, state) {
    await shoot(page, state, "phone-2");
    await scrollTo(page, page.getByText("home", { exact: true }).first(), 72);
    await page.waitForTimeout(600);
    await shoot(page, state, "phone");
  },
};

(async () => {
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  const blocked = [];
  for (const platform of PLATFORMS) {
    if (!views[platform]) throw new Error(`unknown platform ${platform}`);
    const { context, page, state } = await openConsole(browser, platform);
    await views[platform](page, state);
    blocked.push(...state.blocked);
    await context.close();
  }
  await browser.close();
  if (blocked.length) console.log(`blocked outside requests:\n  ${[...new Set(blocked)].join("\n  ")}`);
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
