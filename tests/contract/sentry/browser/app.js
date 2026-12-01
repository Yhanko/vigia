// @sentry/browser inside a jsdom window: the browser SDK code path (fetch
// transport, browser stack parser, event processors) without a full browser.
const { JSDOM } = require("jsdom");

const dom = new JSDOM("<!doctype html><html><body></body></html>", {
  url: "https://shop.example.test/checkout",
});
const win = dom.window;
win.fetch = fetch.bind(globalThis);
for (const key of ["window", "self", "document", "navigator", "location", "history"]) {
  Object.defineProperty(globalThis, key, {
    value: key === "window" || key === "self" ? win : win[key],
    configurable: true,
    writable: true,
  });
}

const Sentry = require("@sentry/browser");

class MatrixAlpha extends Error {
  constructor(m) {
    super(m);
    this.name = "MatrixAlpha";
  }
}
class MatrixBeta extends Error {
  constructor(m) {
    super(m);
    this.name = "MatrixBeta";
  }
}

function chargeCard(order) {
  throw new MatrixAlpha(`order ${order} failed`);
}
function loadCart() {
  throw new MatrixBeta("cart service unavailable");
}
function capture(fn) {
  try {
    fn();
  } catch (e) {
    Sentry.captureException(e);
  }
}

(async () => {
  Sentry.init({
    dsn: process.env.SENTRY_DSN,
    environment: "production",
    release: "matrix-browser@1.0.0",
    // Global handlers (onerror, unhandledrejection) need a real page.
    defaultIntegrations: false,
    integrations: [Sentry.dedupeIntegration()],
  });
  capture(() => chargeCard(1001));
  capture(() => chargeCard(1002)); // same error, other line: must group
  capture(() => loadCart());
  if (!(await Sentry.flush(10000))) {
    console.error("flush timed out");
    process.exit(1);
  }
  console.log("MATRIX-SENT");
})();
