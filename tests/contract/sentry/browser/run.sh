set -eu
mkdir -p /app && cd /app && cp /sdk/app.js . && npm init -y >/dev/null
npm install --no-audit --no-fund --loglevel=error "@sentry/browser@${SDK_VERSION}" jsdom@25.0.1
node app.js
