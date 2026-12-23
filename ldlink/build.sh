#!/bin/sh
# Build LDLink from the command line (macOS + Xcode required).
#
#   ./build.sh                      # unsigned build (for TrollStore / re-signing)
#   TEAM_ID=ABCDE12345 ./build.sh   # signed with your team, ready to install
set -eu
cd "$(dirname "$0")"

if [ -n "${TEAM_ID:-}" ]; then
    xcodebuild -project LDLink.xcodeproj -scheme LDLink \
        -destination 'generic/platform=iOS' \
        -derivedDataPath build \
        DEVELOPMENT_TEAM="$TEAM_ID" \
        CODE_SIGN_STYLE=Automatic \
        build
else
    xcodebuild -project LDLink.xcodeproj -scheme LDLink \
        -destination 'generic/platform=iOS' \
        -derivedDataPath build \
        CODE_SIGNING_ALLOWED=NO \
        build
fi

APP="build/Build/Products/Debug-iphoneos/LDLink.app"
echo
echo "Built: $APP"
echo "For an IPA: zip -r LDLink.ipa Payload  (after copying the .app into Payload/)"
