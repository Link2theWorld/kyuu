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

### The app of a release

After the release is published, at its tag:

```sh
./desktop/macos/release.sh v0.14.0            # makes and checks dist/KYUU-0.14.0-mac.dmg
./desktop/macos/release.sh v0.14.0 --upload   # and adds it to the release
```

The app then holds the `kyuu` programs of that release, checked against its `SHA256SUMS`. The certificate stays on the Mac of the maintainer; no build server has it.

### Entitlements

The hardened runtime is used with no entitlements file:

- No App Sandbox (`com.apple.security.app-sandbox`): the app runs `/bin/sh` and `Contents/Helpers/kyuu`, listens on `127.0.0.1` and connects out to the user's servers and tools such as `claude`.
- Library validation stays on: every Mach-O file in the bundle is signed with the same identity, and nothing unsigned is loaded.
- No JIT or unsigned-executable-memory exception: WebKit runs JavaScript in its own WebContent process, and the Swift shell compiles no code at runtime.

## Downloads

A link with `download` from the console or a `blob:` URL opens a save panel through `WKDownload`, with the suggested name filled in. Nothing is opened after saving. Other links on `http`, `https` or `mailto` still open in the browser or mail app.

## Pictures of the sites

For the sites at Cloudflare, the console asks the app for a picture of the home page once a day. The app opens `https://<site>/` in a web view of its own, out of sight and without the cookies of anything else, and saves `.kyuu/pictures/<site>.jpg` next to the other data. In a browser, the console shows the pictures that are there and takes none.

## Notifications

While its window is not in front, the app tells about an intrusion and about new alerts to fix now, once each. It asks `/api/v1/home` of its own helper every 30 s and reads only IDs from the answer: the words of a notification are fixed in `main.swift`. A click opens the window at that intrusion or alert. The switch is in the console under Settings, Notifications.

## Background protection

On the first close of the own-servers window (not sample data) KYUU asks whether to keep protecting: then it stays in the menu bar without a Dock icon, and can also start at login. Cmd-Q, Quit or choosing not to keep protecting stops the helper and quits.
If the helper stops after the page has run, KYUU restarts it on the same port after 2 s, 10 s, 60 s and then every 5 minutes (the count resets after 10 minutes of uptime), without an alert; the first start only alerts and quits when a window is open.
A notification reports three failures in a row (or a failed first start with no window) and once when protection is back, and the open page gets `dataset.background`, `dataset.login`, `dataset.notices` and a `kyuushell` event when these settings change.
