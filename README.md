# JivingJibe

[<img src="docs/badge_obtainium.png" alt="Get it on Obtainium" height="48">](https://apps.obtainium.imranr.dev/redirect?r=obtainium://app/%7B%22id%22%3A%22dev.oddbyte.jivingjibe%22%2C%22url%22%3A%22https%3A%2F%2Foddbyte.dev%2Fobtainium%2Foddbyte%2Fjivingjibe%2F%22%2C%22author%22%3A%22oddbyte%22%2C%22name%22%3A%22jivingjibe%22%2C%22overrideSource%22%3A%22HTML%22%2C%22additionalSettings%22%3A%22%7B%5C%22intermediateLink%5C%22%3A%5B%7B%5C%22customLinkFilterRegex%5C%22%3A%5C%22%2Fa%2F%5B%5E%2F%5D%2B%2F%24%5C%22%2C%5C%22autoLinkFilterByArch%5C%22%3Atrue%2C%5C%22skipSort%5C%22%3Atrue%7D%5D%2C%5C%22versionExtractionRegEx%5C%22%3A%5C%22%2Freleases%2Fdownload%2F%28%5B%5E%2F%5D%2B%29%2F%5C%22%2C%5C%22matchGroupToUse%5C%22%3A%5C%221%5C%22%2C%5C%22releaseDateRegEx%5C%22%3A%5C%22released%20%28%5C%5C%5C%5Cd%7B4%7D-%5C%5C%5C%5Cd%5C%5C%5C%5Cd-%5C%5C%5C%5Cd%5C%5C%5C%5CdT%5C%5C%5C%5Cd%5C%5C%5C%5Cd%3A%5C%5C%5C%5Cd%5C%5C%5C%5Cd%3A%5C%5C%5C%5Cd%5C%5C%5C%5CdZ%29%5C%22%2C%5C%22releaseDateMatchGroup%5C%22%3A%5C%221%5C%22%2C%5C%22appAuthor%5C%22%3A%5C%22oddbyte%5C%22%7D%22%7D)

JivingJibe is an SMS, MMS, and RCS messaging app for Android. It can register with Google's Jibe RCS backend, so you get RCS (and e2ee MLS chats) with Google Messages / Crapple users, all w/o Google Messages or Play services on the phone.

RCS messages get stored in the android SMS/MMS database and get tagged, so this should work cross-profile (for Graphene users, this is assuming your secondary user has access to sms/calling).

## Compatibility
Some carriers like Tracfone are currently known to be incompatible. I am working in figuring out why this is happening, and hopefully fixing it.
This project was made and tested on GrapheneOS and Cape; this combo will get you the best support from me.

## Build
First, set ANDROID_HOME and ANDROID_NDK. Then, run:
```
./build.sh
```

### Droidbard
DroidGuard is required by Jibe to register. In Messages, DG runs inside my droidbard project, which you can find here: https://oddbyte.dev/git/oddbyte/droidbard.git

The build script builds droidbard, the MLS engine in `mls/` (Rust, mls-rs 0.58.0), and packs signed APKs (for arm64-v8a, armeabi-v7a, x86_64, x86) into `out/`.

## License
GPL-2.0-or-later. The full text is in COPYING. See LICENSE-NOTES.md for the third-party parts.
