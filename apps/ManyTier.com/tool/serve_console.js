// Same-origin front for the ManyTier web console, used by capture_showcase.sh.
//
// Serves the Flutter web build as static files and forwards the service API
// paths (/status, /peer, /network, /moon, /controller) to a local
// `manytier service`, adding the X-ZT1-Auth token on the server side. This is
// the deployment packages/zerotier/README.md ("Browsers") describes: the
// service answers no CORS preflight, so the page and the API share an origin
// and the token never reaches the browser.
//
// Usage: node serve_console.js <web-build-dir> <listen-port> <api-port> <authtoken-file>
// Listens on 127.0.0.1 only. No dependencies beyond Node.
const http = require("http");
const fs = require("fs");
const path = require("path");

const [root, listenPort, apiPort, tokenFile] = process.argv.slice(2);
if (!root || !listenPort || !apiPort || !tokenFile) {
  console.error("usage: node serve_console.js <web-build-dir> <listen-port> <api-port> <authtoken-file>");
  process.exit(2);
}
const token = fs.readFileSync(tokenFile, "utf8").trim();
const API = /^\/(status|peer|network|moon|controller)(\/|\?|$)/;
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript",
  ".mjs": "text/javascript",
  ".json": "application/json",
  ".wasm": "application/wasm",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".ttf": "font/ttf",
  ".otf": "font/otf",
  ".ico": "image/x-icon",
  ".bin": "application/octet-stream",
  ".symbols": "text/plain",
};

http
  .createServer((req, res) => {
    if (API.test(req.url)) {
      const headers = { ...req.headers, host: `127.0.0.1:${apiPort}`, "x-zt1-auth": token };
      delete headers.origin;
      delete headers.referer;
      const upstream = http.request(
        { host: "127.0.0.1", port: Number(apiPort), path: req.url, method: req.method, headers },
        (up) => {
          res.writeHead(up.statusCode, up.headers);
          up.pipe(res);
        },
      );
      upstream.on("error", () => {
        res.writeHead(502);
        res.end("service unreachable");
      });
      req.pipe(upstream);
      return;
    }
    const urlPath = decodeURIComponent(req.url.split("?")[0]);
    let file = path.normalize(path.join(root, urlPath));
    if (!file.startsWith(path.resolve(root))) {
      res.writeHead(403);
      res.end();
      return;
    }
    if (fs.existsSync(file) && fs.statSync(file).isDirectory()) file = path.join(file, "index.html");
    fs.readFile(file, (err, data) => {
      if (err) {
        res.writeHead(404);
        res.end("not found");
        return;
      }
      res.writeHead(200, {
        "content-type": TYPES[path.extname(file)] || "application/octet-stream",
        "cache-control": "no-store",
      });
      res.end(data);
    });
  })
  .listen(Number(listenPort), "127.0.0.1", () => {
    console.log(`serving ${root} on http://127.0.0.1:${listenPort} (API -> 127.0.0.1:${apiPort})`);
  });
