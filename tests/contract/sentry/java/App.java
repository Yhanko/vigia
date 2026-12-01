// Minimal io.sentry:sentry app for the Vigia SDK matrix (ADR-017 §3.10).
// sentry-spring-boot sends through this same core client and transport.
import io.sentry.Sentry;

public class App {
  static class MatrixAlpha extends RuntimeException {
    MatrixAlpha(String m) {
      super(m);
    }
  }

  static class MatrixBeta extends RuntimeException {
    MatrixBeta(String m) {
      super(m);
    }
  }

  static void chargeCard(int order) {
    throw new MatrixAlpha("order " + order + " failed");
  }

  static void loadCart() {
    throw new MatrixBeta("cart service unavailable");
  }

  static void capture(Runnable r) {
    try {
      r.run();
    } catch (RuntimeException e) {
      Sentry.captureException(e);
    }
  }

  public static void main(String[] args) {
    Sentry.init(
        o -> {
          o.setDsn(System.getenv("SENTRY_DSN"));
          o.setEnvironment("production");
          o.setRelease("matrix-java@1.0.0");
          o.addInAppInclude("App");
        });
    capture(() -> chargeCard(1001));
    capture(() -> chargeCard(1002)); // same error, other line: must group
    capture(App::loadCart);
    Sentry.flush(10000);
    Sentry.close();
    System.out.println("MATRIX-SENT");
  }
}
