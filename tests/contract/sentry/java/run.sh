set -eu
mkdir -p /app && cd /app
# io.sentry:sentry (core) has no runtime dependencies: one jar is enough.
wget -q -O sentry.jar "https://repo1.maven.org/maven2/io/sentry/sentry/${SDK_VERSION}/sentry-${SDK_VERSION}.jar"
java -cp sentry.jar /sdk/App.java
