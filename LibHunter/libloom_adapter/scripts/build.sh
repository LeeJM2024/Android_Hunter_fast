#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SRC_DIR="$ROOT_DIR/src"
BUILD_DIR="$ROOT_DIR/build"
DIST_DIR="$ROOT_DIR/dist"
MAIN_CLASS="com.libhunter.libloom.LibloomAdapter"

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR/classes" "$DIST_DIR"

find "$SRC_DIR" -name '*.java' > "$BUILD_DIR/sources.list"
if [[ ! -s "$BUILD_DIR/sources.list" ]]; then
  echo "No Java sources found in $SRC_DIR" >&2
  exit 1
fi

javac -encoding UTF-8 -d "$BUILD_DIR/classes" @"$BUILD_DIR/sources.list"

MANIFEST="$BUILD_DIR/manifest.mf"
cat > "$MANIFEST" <<MANIFEST
Manifest-Version: 1.0
Main-Class: $MAIN_CLASS
MANIFEST

jar cfm "$DIST_DIR/libloom-adapter.jar" "$MANIFEST" -C "$BUILD_DIR/classes" .

echo "Built: $DIST_DIR/libloom-adapter.jar"
