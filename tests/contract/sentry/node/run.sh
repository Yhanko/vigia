set -eu
mkdir -p /app && cd /app && cp /sdk/app.js . && npm init -y >/dev/null
npm install --no-audit --no-fund --loglevel=error "@sentry/node@${SDK_VERSION}"
node app.js
