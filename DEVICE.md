# Install Parcel and test your own app on an iPad

Use a Mac with Xcode 16.4, Homebrew, and a paired, unlocked iPad running iPadOS 17 or later. Sign into Xcode under Settings → Accounts. Enable Developer Mode on the iPad. In Window → Devices and Simulators, copy the iPad's hardware identifier. Use the hardware identifier for the Xcode destination even if CoreDevice displays a different UUID.

## Build and install Parcel

Run these commands in the extracted project root after replacing the three example values.

```bash
brew install xcodegen openssl@3 autoconf automake libtool pkgconf
export DEVELOPMENT_TEAM="YOUR_TEAM_ID"
export PARCEL_BUNDLE_ID="com.yourdomain.Parcel"
export DEVICE="YOUR_IPAD_IDENTIFIER"
LAUNCH=1 bash CI/device.sh "$DEVICE"
```

This allows Xcode to register the device and update provisioning on your team. The first build supplies the public Apple profile signer certificate from Xcode's embedded profile. Parcel is rebuilt with that certificate pinned locally. If the signer changes, review the new certificate before replacing CI/profile-signer.der. Keep local signing material and generated headers out of Git.

For device-restricted apps, Parcel's own provisioning profile must list exactly one iPad. Automatic signing can include multiple devices. If that happens, use a development profile limited to this iPad for Parcel in Xcode and run the target on the device. The imported app's allowlist alone cannot identify the current iPad.

## Sign an app

1. Create an Apple Development certificate in Xcode's Manage Certificates window if needed. In Keychain Access → My Certificates, export the matching certificate and private key together as a password-protected P12. A certificate without its private key cannot sign.
2. Obtain an Apple development profile for your app's exact bundle ID and each extension, including this certificate and iPad. Wildcard IDs are unsupported. Account capabilities and access to downloadable profiles depend on team membership.
3. Transfer these files privately to the iPad. Keep passwords and keys off GitHub and out of chat. Import your own unencrypted IPA into Parcel. Open its details and choose **Import P12 or provisioning profiles**. Select all profiles together. Enter the password in Parcel. The identity and password are stored in the device Keychain. Remove temporary transfer copies after import.
4. Choose the identity, tap **Sign and package IPA**, then **Save or share signed IPA**. Transfer Signed.ipa privately to the Mac. The exporter writes regular files in ZIP32 format and rejects symlinks and oversized archives.

## Install the export

```bash
LAUNCH=1 bash CI/device.sh "$DEVICE" "$HOME/Downloads/Signed.ipa"
```

The script extracts a Parcel export, checks the code signature, installs the app through Apple's devicectl and checks the installed bundle ID. Omit LAUNCH=1 to skip opening the app. Installing the same bundle ID can replace a previous build. Confirm the expected version opens on the iPad. The device makes the final provisioning and entitlement checks.

The generated CI identity and profiles are for tests only. A passing simulator test does not establish that iPadOS will accept the app.
