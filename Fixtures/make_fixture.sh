#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
out=$PWD
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
app=Payload/Fixture.app
mkdir -p "$app"
echo 'int main(void) { return 0; }' > main.c
for arch in arm64 x86_64; do
  if [[ $arch == arm64 ]]; then sdk=iphoneos; target=arm64-apple-ios17.0; else sdk=iphonesimulator; target=x86_64-apple-ios17.0-simulator; fi
  if [[ $(uname -s) == Darwin ]]; then
    xcrun --sdk "$sdk" clang -arch "$arch" -target "$target" -Wl,-no_adhoc_codesign,-headerpad,0x400 main.c -o "$arch"
  else
    # SDK-free test executable only. No system calls or platform libraries.
    "${ZIG:?}" cc -target "${arch/arm64/aarch64}-ios.17.0" -O2 -c main.c -o main.o
    "${LD64:?}" -arch "$arch" -platform_version ios 17.0 17.0 -no_adhoc_codesign -headerpad 0x400 main.o -o "$arch"
  fi
done
cp arm64 "$app/Fixture"
python3 - <<'PY'
import plistlib
plistlib.dump(dict(CFBundleExecutable="Fixture",CFBundleIdentifier="org.example.fixture",
 CFBundleName="Fixture",CFBundleVersion="1",CFBundleShortVersionString="1.0",CFBundlePackageType="APPL",
 MinimumOSVersion="17.0"),open("Payload/Fixture.app/Info.plist","wb"))
PY
zip -0 -q -r fixture.ipa Payload
python3 - <<'PY'
import struct,pathlib
b=bytearray(16384)
struct.pack_into(">II",b,0,0xcafebabe,2)
for n,name in enumerate(["arm64","x86_64"]):
    data=pathlib.Path(name).read_bytes()
    cpu,sub=struct.unpack_from("<II",data,4)
    b.extend(bytes(-len(b)%16384))
    struct.pack_into(">5I",b,8+n*20,cpu,sub,len(b),len(data),14)
    b.extend(data)
pathlib.Path("Payload/Fixture.app/Fixture").write_bytes(b)
PY
zip -0 -q -r fat.ipa Payload
cp fixture.ipa fat.ipa "$out/"
if [[ ${1:-} == --ipa-only ]]; then exit 0; fi
# Public test material only. The private CA key is discarded.
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj '/CN=Parcel Test CA' -keyout ca.key -out ca.pem
openssl req -newkey rsa:2048 -nodes -subj '/CN=Parcel Fixture/OU=PARCELTEST' -keyout leaf.key -out leaf.csr
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 3650 -out leaf.pem
openssl x509 -in ca.pem -outform DER -out "$out/test-signer.der"
openssl x509 -in leaf.pem -outform DER -out leaf.der
openssl rand -hex 24 > "$work/test-password"
openssl pkcs12 -export -inkey leaf.key -in leaf.pem -certfile ca.pem -out "$out/fixture.p12" -passout "file:$work/test-password"
cp "$work/test-password" "$out/fixture.password"
python3 - <<'PY'
import datetime,plistlib,uuid
for name in ("fixture","other"):
    bundle="org.example."+name
    team="PARCELTEST"
    p=dict(Name="Parcel Test Only",UUID=str(uuid.uuid4()),TeamIdentifier=[team],
        ApplicationIdentifierPrefix=[team],ExpirationDate=datetime.datetime(2035,1,1),
        ProvisionedDevices=["00008110-0000000000000001"],DeveloperCertificates=[open("leaf.der","rb").read()],
        Entitlements={"application-identifier":team+"."+bundle,"com.apple.developer.team-identifier":team})
    plistlib.dump(p,open(name+".plist","wb"))
PY
for name in fixture other; do
  openssl cms -sign -binary -nodetach -md sha256 -in "$name.plist" -signer ca.pem -inkey ca.key -outform DER -out "$out/$name.mobileprovision"
done
