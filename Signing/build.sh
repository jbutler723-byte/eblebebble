#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
for sdk in iphoneos iphonesimulator; do
  if ! path=$(xcrun --sdk "$sdk" --show-sdk-path) || [[ ! -d "$path" ]]; then
    echo "error: missing $sdk SDK. Select full Xcode with xcode-select." >&2
    exit 1
  fi
done
python3 CI/pins.py > CI/pin.h
mkdir -p .build
sim=$(uname -m)
stamp=$( (cat Signing/build.sh; echo "$sim"; xcodebuild -version; xcrun --sdk iphoneos --show-sdk-version) | shasum -a 256 )
names=(OpenSSL libplist zsign ldid)
valid=true
for name in "${names[@]}"; do
  archive="lib${name#lib}.a"
  dir="Signing/$name.xcframework"
  [[ -s "$dir/Info.plist" && -s "$dir/ios-arm64/$archive" && -s "$dir/ios-${sim}-simulator/$archive" ]] || valid=false
done
if [[ $valid == true && -f .build/vendor.sha && $(cat .build/vendor.sha) == "$stamp" ]]; then exit 0; fi
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
fetch() {
  git init -q "$w/$1"
  git -C "$w/$1" fetch --depth=1 "https://github.com/$2.git" "$3"
  git -C "$w/$1" checkout -q --detach FETCH_HEAD
  [[ $(git -C "$w/$1" rev-parse HEAD) == "$3" ]]
}
fetch x x2on/OpenSSL-for-iPhone adb50a7b080ba89b29018eb3cb1018cc3843cf1f
fetch ssl openssl/openssl 286ddeaac037533bbdce65b3c689e3f7ffebf0f6
fetch plist libimobiledevice/libplist 2117b8fdb6b4096455bd2041a63e59a028120136
fetch z zhlynn/zsign 9299685bab7ef99827e06e5dfda93af747386590
fetch l opa334/ldid aaf8f23d7975ecdb8e77e3a8f22253e0a2352cef
(
  cd "$w/x"
  # OpenSSL 3 removed the 1.1 asm() inheritance helper.
  perl -pi -e 's/, asm\("[^"]+"\)//g' config/20-ios-tvos-cross.conf
  git -C "$w/ssl" archive --prefix=openssl-3.5.6/ --format=tar.gz HEAD > openssl-3.5.6.tar.gz
  CONFIG_OPTIONS='no-asm no-apps --libdir=lib' bash build-libssl.sh --version=3.5.6 \
    --targets="ios-cross-arm64 ios-sim-cross-$sim" --ios-min-sdk=17.0 \
    --disable-bitcode --deprecated --verbose-on-error
)
z="$w/z/src"
perl -pi -e 's/^([ \t]*)ZBundle\(\);/$1ZBundle();\n    friend struct ParcelNode;/' "$z/bundle.h"
grep -q 'friend struct ParcelNode' "$z/bundle.h"
(cd "$w/plist"; RELEASE_VERSION=2.6.0 NOCONFIGURE=1 bash autogen.sh)
for sdk in iphoneos iphonesimulator; do
  arch=arm64
  host=aarch64
  target=arm64-apple-ios17.0
  platform=iPhoneOS
  if [[ $sdk == iphonesimulator ]]; then
    arch=$sim
    if [[ $arch == x86_64 ]]; then host=x86_64; fi
    target="$arch-apple-ios17.0-simulator"
    platform=iPhoneSimulator
  fi
  dest="$w/$sdk"
  mkdir -p "$dest"/{obj,plist-build,OpenSSL,libplist,zsign,ldid}
  ssl="$w/x/bin/$platform$(xcrun --sdk iphoneos --show-sdk-version)-$arch.sdk"
  cp -R "$ssl/include/openssl" "$dest/OpenSSL/"
  xcrun libtool -static -o "$dest/libOpenSSL.a" "$ssl/lib/libssl.a" "$ssl/lib/libcrypto.a"
  sysroot=$(xcrun --sdk "$sdk" --show-sdk-path)
  (
    cd "$dest/plist-build"
    export CC="$(xcrun --sdk "$sdk" -f clang)" CXX="$(xcrun --sdk "$sdk" -f clang++)"
    export CFLAGS="-target $target -isysroot $sysroot -O2" CXXFLAGS="-target $target -isysroot $sysroot -O2"
    export LDFLAGS="-target $target -isysroot $sysroot"
    "$w/plist/configure" --build="$("$w/plist/config.guess")" --host="$host-apple-darwin" \
      --without-cython --without-tests --disable-shared --enable-static --prefix="$dest/prefix"
    make -C libcnary -j4
    make -C src -j4 libplist-2.0.la
    cp src/.libs/libplist-2.0.a "$dest/libplist.a"
  )
  cp -R "$w/plist/include/plist" "$dest/libplist/"
  flags=(-target "$target" -isysroot "$sysroot" -std=c++17 -O2 -I"$dest/OpenSSL" -I"$dest/libplist")
  for src in "$z"/{archo,bundle,macho,openssl,signing}.cpp "$z"/common/{fs,json,log,sha,timer,util}.cpp; do
    xcrun clang++ "${flags[@]}" -I"$z" -I"$z/common" -c "$src" -o "$dest/obj/$(basename "$src").o"
  done
  cp "$z/"*.h "$z/common/"*.h "$dest/zsign/"
  xcrun libtool -static -o "$dest/libzsign.a" "$dest/obj/"*.o
  xcrun clang++ "${flags[@]}" -Dmain=parcel_ldid_cli '-DLDID_VERSION="parcel"' -c "$w/l/ldid.cpp" -o "$dest/ldid.o"
  cp "$w/l/ldid.hpp" "$dest/ldid/"
  xcrun libtool -static -o "$dest/libldid.a" "$dest/ldid.o"
done
for name in "${names[@]}"; do
  archive="lib${name#lib}.a"
  xcodebuild -create-xcframework \
    -library "$w/iphoneos/$archive" -headers "$w/iphoneos/$name" \
    -library "$w/iphonesimulator/$archive" -headers "$w/iphonesimulator/$name" \
    -output "$w/$name.xcframework"
done
for name in "${names[@]}"; do
  if [[ -d "Signing/$name.xcframework" ]]; then mv "Signing/$name.xcframework" "$w/old-$name"; fi
  mv "$w/$name.xcframework" Signing/
done
echo "$stamp" > .build/vendor.sha
