#!/bin/bash
# Run locally on a Mac with Xcode and a paired, unlocked development iPad.
set -euo pipefail
if [[ $(uname -s) != Darwin ]] || ! xcrun --find devicectl >/dev/null; then
  echo "This operation needs macOS and Xcode 16 or later." >&2
  exit 1
fi
device=${1:?Supply the paired device identifier from Xcode Devices and Simulators}
ipa=${2:-}
if [[ -n $ipa && $ipa != /* ]]; then ipa="$PWD/$ipa"; fi
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if [[ -z $ipa ]]; then
  : "${DEVELOPMENT_TEAM:?Set DEVELOPMENT_TEAM to your Xcode team ID}"
  : "${PARCEL_BUNDLE_ID:?Set PARCEL_BUNDLE_ID to a unique ID for Parcel}"
  bash Signing/build.sh
  xcodegen generate
  build() {
    xcodebuild -project Parcel.xcodeproj -scheme Parcel -configuration Debug \
      -destination "platform=iOS,id=$device" -derivedDataPath "$work/Build" \
      -allowProvisioningUpdates -allowProvisioningDeviceRegistration \
      PARCEL_CODE_SIGN=YES CODE_SIGNING_ALLOWED=YES CODE_SIGNING_REQUIRED=YES CODE_SIGN_STYLE=Automatic \
      DEVELOPMENT_TEAM="$DEVELOPMENT_TEAM" PRODUCT_BUNDLE_IDENTIFIER="$PARCEL_BUNDLE_ID" build
  }
  build
  app="$work/Build/Build/Products/Debug-iphoneos/Parcel.app"
  # Only take the public profile signer from this Xcode-provisioned build.
  profile="$app/embedded.mobileprovision"
  codesign --verify --deep --strict "$app"
  security cms -D -i "$profile" -o "$work/profile.plist"
  ssl="$(brew --prefix openssl@3)/bin/openssl"
  "$ssl" cms -verify -binary -inform DER -in "$profile" -noverify \
    -signer "$work/signer.pem" -out "$work/content.plist"
  "$ssl" x509 -in "$work/signer.pem" -outform DER -out "$work/profile-signer.der"
  if ! cmp -s "$work/profile-signer.der" CI/profile-signer.der; then
    if [[ -e CI/profile-signer.der ]]; then
      echo "Existing profile signer differs. Review the local pin before changing it." >&2
      exit 1
    fi
    cp "$work/profile-signer.der" CI/profile-signer.der
    python3 CI/pins.py > CI/pin.h
    build
  fi
else
  # Accept Parcel exports with one app and regular files only.
  python3 - "$ipa" "$work" <<'PY'
import pathlib,sys,zipfile,stat,shutil
dest=pathlib.Path(sys.argv[2])
with zipfile.ZipFile(sys.argv[1]) as z:
    apps=set()
    for entry in z.infolist():
        parts=entry.filename.split('/')
        mode=entry.external_attr >> 16
        if (len(parts)<3 or parts[0]!='Payload' or not parts[1].endswith('.app')
            or any(p in ('','.','..') for p in parts) or not stat.S_ISREG(mode)
            or entry.compress_type != zipfile.ZIP_STORED):
            sys.exit('Expected a signed IPA exported by Parcel.')
        apps.add(parts[1])
        if len(apps)>1: sys.exit('Multiple main apps.')
        path=dest.joinpath(*parts)
        path.parent.mkdir(parents=True,exist_ok=True)
        with z.open(entry) as src, path.open('xb') as dst: shutil.copyfileobj(src,dst)
        path.chmod(0o755 if mode & 0o111 else 0o644)
PY
  apps=("$work"/Payload/*.app)
  app="${apps[0]}"
fi
test -f "$app/embedded.mobileprovision"
codesign --verify --deep --strict --verbose=2 "$app"
bundle=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$app/Info.plist")
xcrun devicectl device install app --device "$device" "$app"
xcrun devicectl device info apps --device "$device" --json-output "$work/apps.json"
python3 - "$work/apps.json" "$bundle" <<'PY'
import json,sys
apps=json.load(open(sys.argv[1]))['result']['apps']
if not any(a.get('bundleIdentifier')==sys.argv[2] for a in apps):
    sys.exit('Device did not report the installed bundle identifier.')
print('Installed',sys.argv[2])
PY
if [[ ${LAUNCH:-0} == 1 ]]; then
  xcrun devicectl device process launch --device "$device" "$bundle"
fi
