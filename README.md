# JivingJibe

JivingJibe is an SMS, MMS, and RCS messages app for Android. It talks to Google's Jibe RCS backend directly, so you get RCS chats (and end-to-end encrypted MLS chats) with Google Messages users w/o Google Messages or Play services on the phone.

DroidGuard runs inside droidbard, which gets cloned from https://oddbyte.dev/git/oddbyte/droidbard.git at build time.

RCS messages get stored in the normal telephony SMS/MMS database and tagged as RCS, so they survive a data wipe or a switch to another messages app.

## Build
First, set ANDROID_HOME and ANDROID_NDK. Then, run:
```
./build.sh
```

The script clones droidbard, builds libdroidbard.so per ABI, builds the MLS engine in `mls/` (Rust, mls-rs 0.58.0) per ABI, and packs a signed APK per ABI (arm64-v8a, armeabi-v7a, x86_64, x86) into `out/`.

## License

GPL-2.0-or-later. The full text is in COPYING. See LICENSE-NOTES.md for the third-party parts.
