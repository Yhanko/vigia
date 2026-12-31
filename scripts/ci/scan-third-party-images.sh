#!/usr/bin/env bash
# Scans the images of other projects that the Compose files run (CTO #121).
#
#   scan-third-party-images.sh list   prints the images, one per line
#   scan-third-party-images.sh        scans them; fails when one has a HIGH or
#                                     CRITICAL vulnerability that a newer image
#                                     may fix, and that .trivyignore does not accept
#
# The images of Vigia are scanned by ci.yml, on every change.
set -euo pipefail
cd "$(dirname "$0")/../.."

TRIVY_IMAGE="${TRIVY_IMAGE:-aquasec/trivy:0.69.3}"

images="$(sed -nE 's/^[[:space:]]+image:[[:space:]]*"?([^"[:space:]]+)"?.*$/\1/p' compose*.yaml |
  grep -vE '^(vigia-|\$\{VIGIA_IMAGE_REGISTRY)' | sort -u)"
if [ -z "$images" ]; then
  echo "no images found in the Compose files" >&2
  exit 2
fi
if unpinned="$(grep -vE '@sha256:[0-9a-f]{64}$' <<<"$images")"; then
  echo "images without a digest: $unpinned" >&2
  exit 2
fi
if [ "${1:-}" = list ]; then
  echo "$images"
  exit 0
fi

summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
cache="$(mktemp -d)"
trap 'docker run --rm -v "$cache:/c" --entrypoint sh "$TRIVY_IMAGE" -c "rm -rf /c/*" || true; rm -rf "$cache"' EXIT
vulnerable=0 broken=0
echo "| Image | Result |" >>"$summary"
echo "|---|---|" >>"$summary"
while IFS= read -r image; do
  echo "== $image"
  status=0
  # Pulled first: Docker resumes a broken download, and Trivy does not.
  docker pull --quiet "$image" </dev/null &&
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock:ro -v "$cache:/root/.cache" -v "$PWD/.trivyignore:/.trivyignore:ro" "$TRIVY_IMAGE" \
    image --quiet --no-progress --timeout 15m --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed \
    --ignorefile /.trivyignore --exit-code 10 "$image" </dev/null || status=$?
  case "$status" in
    0) result="clean" ;;
    10) result="has fixable vulnerabilities" vulnerable=1 ;;
    *) result="could not be scanned" broken=1 ;;
  esac
  echo "| \`${image%@*}\` | $result |" >>"$summary"
done <<<"$images"

[ "$broken" -eq 0 ] || exit 2
[ "$vulnerable" -eq 0 ] || exit 1
