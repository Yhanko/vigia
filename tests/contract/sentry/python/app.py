"""Minimal sentry-sdk app for the Vigia SDK matrix (ADR-017 §3.10)."""

import os

import sentry_sdk


class MatrixAlpha(Exception):
    pass


class MatrixBeta(Exception):
    pass


def charge_card(order):
    raise MatrixAlpha(f"order {order} failed")


def load_cart():
    raise MatrixBeta("cart service unavailable")


def capture(fn, *args):
    try:
        fn(*args)
    except Exception as exc:  # noqa: BLE001 - the SDK must see it
        sentry_sdk.capture_exception(exc)


sentry_sdk.init(dsn=os.environ["SENTRY_DSN"], environment="production", release="matrix-python@1.0.0")
capture(charge_card, 1001)
capture(charge_card, 1002)  # same error, other line: must group
capture(load_cart)
sentry_sdk.flush(timeout=10)
print("MATRIX-SENT")
