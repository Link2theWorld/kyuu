# KYUU for Mac

Builds `dist/KYUU.app` and `dist/KYUU-<version>-mac.dmg` (with `KYUU-<version>-mac.dmg.sha256` beside it). Both the app and the `kyuu` helper inside it contain `arm64` and `x86_64`. The dmg holds `KYUU.app` and a link to `/Applications`.

Needs the Xcode command line tools and Go. Run from anywhere:

```sh
./desktop/macos/build.sh
```

With no certificate options it signs ad-hoc (`codesign --sign -`), as before.

`KYUU_BIN=<file>` uses that `kyuu` binary instead of building one. Give a universal one (or one of a release) if the app must run on both architectures.

## Signing and notarization

Make a keychain profile once for `notarytool` (it prompts for an app-specific password; no password or Apple ID goes into this repo or script):

```sh
xcrun notarytool store-credentials kyuu-release --apple-id <email> --team-id <TEAMID>
```

Then run:

```sh
KYUU_SIGN_IDENTITY="Developer ID Application: <Name> (<TEAMID>)" \
KYUU_NOTARY_PROFILE=kyuu-release \
  ./desktop/macos/build.sh
```

- `KYUU_SIGN_IDENTITY` alone signs `Contents/Helpers/kyuu`, the app and the dmg, with the hardened runtime and a secure timestamp. Another Mac still refuses the first start of an app that Apple has not checked.
- With `KYUU_NOTARY_PROFILE` too, Apple checks the app and the dmg, and both carry the ticket.
- `KYUU_SIGN_IDENTITY=-` runs the same order without a certificate.

### Entitlements

The hardened runtime is used with no entitlements file:

- No App Sandbox (`com.apple.security.app-sandbox`): the app runs `/bin/sh` and `Contents/Helpers/kyuu`, listens on `127.0.0.1` and connects out to the user's servers and tools such as `claude`.
- Library validation stays on: every Mach-O file in the bundle is signed with the same identity, and nothing unsigned is loaded.
- No JIT or unsigned-executable-memory exception: WebKit runs JavaScript in its own WebContent process, and the Swift shell compiles no code at runtime.

## Downloads

A link with `download` from the console or a `blob:` URL opens a save panel through `WKDownload`, with the suggested name filled in. Nothing is opened after saving. Other links on `http`, `https` or `mailto` still open in the browser or mail app.
