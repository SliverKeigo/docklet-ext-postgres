#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo build --release --bin docklet-driver-postgres
rm -rf dist/postgres
mkdir -p dist/postgres
exe=docklet-driver-postgres
[ -f "target/release/${exe}.exe" ] && exe="${exe}.exe"
cp "target/release/$exe" "dist/postgres/$exe"
cp manifest.json dist/postgres/
echo "$(pwd)/dist/postgres"
