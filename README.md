# fonelink

Sends files and photos between one Android phone and one Windows PC, directly over your own network.
There is no account, server, telemetry or update check.

## Set up

Build both apps first (see [Build and test](#build-and-test)). They end up in `dist`.

1. Run `dist\fonelink.exe`. When Windows Firewall asks, allow **private networks** only.
2. Install `dist\fonelink.apk` on the phone (Android 10 or later):
   - Over USB, with USB debugging on: `adb install dist\fonelink.apk`
   - Or copy it to the phone, open it, and allow the install.
3. On the PC choose **Pair phone**, and type the code into the phone app.

## Use

- **Phone to PC:** Share > fonelink in any app, or **Send files**. Files land in `Downloads\fonelink`.
- **PC to phone:** drop files on the PC window, then open fonelink on the phone. Files land in `Downloads/fonelink`.

Closing the PC window keeps it running next to the clock. Right-click the icon there to exit.
Keep the phone app on screen during a transfer, because Android may freeze it in the background.

## How it stays private

- **Only the PC listens** (port 47653, TCP and UDP), and it drops anything that isn't from a private IPv4 address.
  The phone never opens a port, and only connects to private addresses.
- **TLS 1.3 with a certificate on each side.** Each device accepts exactly one certificate: the other's.
  Private keys are created in the Windows key store and Android Keystore, and are marked non-exportable.
- **Pairing** uses a random 60-bit code that works once, lasts 3 minutes and allows 5 tries. Both sides prove they
  know it, bound to both certificates, so someone in the middle can't pass the proof along.
- **Discovery is only a hint.** A device that answers falsely still fails the certificate check.
- **Received names are untrusted.** Paths, reserved names and hidden direction characters are removed, existing files
  are never overwritten, and partial files are deleted. The PC marks files as downloaded, so SmartScreen still applies.
- **Phone permissions:** network and local network only. There is no access to your storage, contacts, texts or notifications.
- **No third-party libraries** apart from Kotlin's standard library.

### What it doesn't protect against

- Malware already running as you on the PC, or on a compromised phone.
- Someone on your network can see that fonelink is running, and when and how much it transfers, but not names or contents.
- Android's `INTERNET` permission can't be limited to the local network, so that limit is in the code (`isPrivate` in `Link.kt`).

## Build and test

You need the .NET 10 SDK, and Android Studio or a JDK with the Android SDK (platform 37).

    dotnet run --project pc-tests
    dotnet publish pc -c Release -r win-x64 --no-self-contained -p:PublishSingleFile=true -p:DebugType=none -o dist
    cd android; .\gradlew assembleRelease     # needs JAVA_HOME, e.g. Android Studio's jbr folder
    copy app\build\outputs\apk\release\app-release.apk ..\dist\fonelink.apk

The APK is signed with your own `~\.android\debug.keystore`, which Android's build tools create. Keep that file private and backed up: updates must be
signed with the same key, or you will have to uninstall and pair again.

To test with an emulator, set `FONELINK_DEV=1` before starting the PC app (it then listens on this PC only, with separate
keys and folders) and pair using the address `10.0.2.2`.

## License

[MIT](LICENSE)
