set -eu
mkdir -p /app && cd /app && cp /sdk/app.php .
composer require --quiet --no-interaction --no-progress "sentry/sentry:${SDK_VERSION}"
# Exclude E_DEPRECATED (24575 = E_ALL & ~E_DEPRECATED) so PHP 8.5's curl_close()
# deprecation inside sentry/sentry:4.0.0 does not add extra warning issues.
php -d error_reporting=24575 app.php
