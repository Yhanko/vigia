// Minimal Sentry (.NET) app for the Vigia SDK matrix (ADR-017 §3.10).
// Sentry.AspNetCore sends through this same SDK and transport.
using Sentry;

class MatrixAlpha(string m) : Exception(m);

class MatrixBeta(string m) : Exception(m);

static class Program
{
    static void ChargeCard(int order) => throw new MatrixAlpha($"order {order} failed");

    static void LoadCart() => throw new MatrixBeta("cart service unavailable");

    static void Capture(Action a)
    {
        try
        {
            a();
        }
        catch (Exception e)
        {
            SentrySdk.CaptureException(e);
        }
    }

    static void Main()
    {
        using (SentrySdk.Init(o =>
        {
            o.Dsn = Environment.GetEnvironmentVariable("SENTRY_DSN");
            o.Environment = "production";
            o.Release = "matrix-dotnet@1.0.0";
        }))
        {
            Capture(() => ChargeCard(1001));
            Capture(() => ChargeCard(1002)); // same error, other line: must group
            Capture(LoadCart);
            SentrySdk.FlushAsync(TimeSpan.FromSeconds(10)).GetAwaiter().GetResult();
        }
        Console.WriteLine("MATRIX-SENT");
    }
}
