#!/bin/bash
set -euo pipefail
app=${1:?Provide the unsigned device Parcel.app directory}
test -x "$app/Parcel"
test -f "$app/Info.plist"
if find "$app" \( -type l -o -iname '*.p12' -o -iname '*.pfx' -o -iname '*.mobileprovision' -o -name fixture.password -o -name _CodeSignature -o -name Fixtures \) -print | grep .; then
  echo "Unexpected link, signing material or test fixture in unsigned build" >&2
  exit 1
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/Payload"
cp -R "$app" "$work/Payload/Parcel.app"
(cd "$work" && zip -q -r Parcel-unsigned.ipa Payload)
unzip -tq "$work/Parcel-unsigned.ipa"
mv "$work/Parcel-unsigned.ipa" .
shasum -a 256 Parcel-unsigned.ipa > Parcel-unsigned.ipa.sha256
