<?php
// Minimal sentry/sentry app for the Vigia SDK matrix (ADR-017 §3.10).
// sentry/sentry-laravel sends through this same client and transport.
require __DIR__ . '/vendor/autoload.php';

class MatrixAlpha extends Exception {}
class MatrixBeta extends Exception {}

function chargeCard(int $order): void
{
    throw new MatrixAlpha("order $order failed");
}

function loadCart(): void
{
    throw new MatrixBeta('cart service unavailable');
}

function capture(callable $fn): void
{
    try {
        $fn();
    } catch (Throwable $e) {
        \Sentry\captureException($e);
    }
}

\Sentry\init(['dsn' => getenv('SENTRY_DSN'), 'environment' => 'production', 'release' => 'matrix-php@1.0.0']);
capture(fn () => chargeCard(1001));
capture(fn () => chargeCard(1002)); // same error, other line: must group
capture(fn () => loadCart());
\Sentry\SentrySdk::getCurrentHub()->getClient()->flush(10);
echo "MATRIX-SENT\n";
