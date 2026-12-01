set -eu
mkdir -p /app && cd /app && cp /sdk/app.php .
composer require --quiet --no-interaction --no-progress "sentry/sentry:${SDK_VERSION}"
php app.php
