// Minimal @sentry/node app for the Vigia SDK matrix (ADR-017 §3.10).
const Sentry = require("@sentry/node");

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
  Sentry.init({ dsn: process.env.SENTRY_DSN, environment: "production", release: "matrix-node@1.0.0" });
  capture(() => chargeCard(1001));
  capture(() => chargeCard(1002)); // same error, other line: must group
  capture(() => loadCart());
  if (!(await Sentry.flush(10000))) {
    console.error("flush timed out");
    process.exit(1);
  }
  console.log("MATRIX-SENT");
})();
