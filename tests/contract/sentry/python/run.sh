set -eu
pip install --quiet --disable-pip-version-check --no-cache-dir --root-user-action=ignore "sentry-sdk==${SDK_VERSION}"
python /sdk/app.py
