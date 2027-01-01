#!/usr/bin/env bash
# Builds the two packages that need third-party libraries: build/gcp_poller.zip and build/evidence_copy.zip
# (handler plus google-auth and requests, Lambda x86_64, Python 3.13). The other functions are zipped by Terraform.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

for name in gcp_poller evidence_copy; do
  PKG="$ROOT/build/${name}_pkg"
  rm -rf "$PKG" "$ROOT/build/$name.zip" && mkdir -p "$PKG"
  python3 -m pip install --quiet --disable-pip-version-check \
    --platform manylinux2014_x86_64 --only-binary=:all: --python-version 3.13 \
    --target "$PKG" -r "$ROOT/lambdas/$name/requirements.txt"
  cp "$ROOT/lambdas/$name/handler.py" "$PKG/"
  find "$PKG" -name "__pycache__" -type d -prune -exec rm -rf {} +
  (cd "$PKG" && python3 -I -c "import shutil; shutil.make_archive('../$name', 'zip', '.')")
  echo "built $ROOT/build/$name.zip"
done
