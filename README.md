> [!CAUTION]
> Google will turn Android into a locked-down platform, restricting your essential freedom to install apps of your choice. Make your voice heard – [**Keep Android Open**](https://keepandroidopen.org/).


<h1 align="center">RCS Messages</h1>

<p align="center">
  <img src="docs/app-icon.png"  alt="Miracle Player Icon" width="150"><br>
  <b>Finally, a degoogled RCS messaging app.</b>
</p>

<p align="center">
  <a href="#about"><b>About</b></a> ·
  <a href="#installation"><b>Installation</b></a> ·
  <a href="#building"><b>Building</b></a> ·
  <a href="#credits"><b>Credits</b></a>
</p>

## 🖼️ Screenshots

<p align="center">
  <img src="docs/screenshots/1-chats.png" width="30%" alt="Chat list">
  <img src="docs/screenshots/2-rcs-encrypted-chat.png" width="30%" alt="End-to-end encrypted RCS chat">
  <img src="docs/screenshots/3-sms-to-rcs-dark.png" width="30%" alt="A chat switching from SMS to RCS, dark mode">
</p>
<p align="center">
  <img src="docs/screenshots/4-settings-dark.png" width="30%" alt="Settings, dark mode">
  <img src="docs/screenshots/5-theme.png" width="30%" alt="Theme picker">
  <img src="docs/screenshots/6-new-conversation.png" width="30%" alt="Start a new conversation">
</p>


<a name="about"></a>

## 🐱 About


Messages is a texting app for Android that gives you RCS without Google Messages or Google Play services. It signs in to RCS directly, so phones running GrapheneOS or other degoogled systems can finally have chats with typing indicators, read receipts, reactions, high-quality photos and end-to-end encryption with Google Messages users. When RCS isn't available, you have the option to fall back to regular SMS and MMS.

It's built on a clean Material You design that follows your wallpaper colors, with light, dark and pitch black themes. Folders, stickers, scheduled messages and birthday reminders are included too.

Messages is a fork of [JivingJibe](https://oddbyte.dev/git/oddbyte/jivingjibe) by oddbyte, who did the hard work of making RCS possible outside Google's apps. This project wouldn't exist without them.
<a name="installation"></a>

## 📲 Installation

<a href="https://github.com/kururin625/RCS-Messages/releases"><img src="https://raw.githubusercontent.com/machiav3lli/oandbackupx/034b226cea5c1b30eb4f6a6f313e4dadcbb0ece4/badge_github.png" alt="Get it on GitHub" height="80"></a> <a href="https://apps.obtainium.imranr.dev/redirect?r=obtainium://add/https://github.com/kururin625/RCS-Messages"><img src="https://raw.githubusercontent.com/ImranR98/Obtainium/main/assets/graphics/badge_obtainium.png" alt="Get it on Obtainium" height="80"></a><br>
<details>
  <summary>For Obtainium users</summary>
  
> When adding it to Obtainium, **turn on "Include prereleases"**. Messages is still in pre-release, and Obtainium will skip it otherwise. You can turn it off once stable releases are available.
  
</details>
<details>
  <summary>APK verification</summary>
  
> To verify you have the correct installation of Messages, use an app like AppVerifier (or a trusted fork like AppVerifier BG) to compare the SHA-256 signing key hash with the .txt file in the releases. You can also get the hash from my [Mastodon](https://mastodon.social/@kururin/117858730895874797).

</details>

<a name="building"></a>

## 🛠️ Building

First, set ANDROID_HOME and ANDROID_NDK. Then, run:

```
./build.sh
```

Droidbard
DroidGuard is required by Jibe to register. In Messages, DG runs inside oddbyte's droidbard project, which you can find here: https://oddbyte.dev/git/oddbyte/droidbard.git

The build script builds droidbard, the MLS engine in mls/ (Rust, mls-rs 0.58.0), and packs signed APKs (for arm64-v8a, armeabi-v7a, x86_64, x86) into out/.

<a name="credits"></a>

## 📜 Credits and license

- Based on [JivingJibe](https://oddbyte.dev/git/oddbyte/jivingjibe) by oddbyte
  and its contributors. Messages is an
  independent fork and isn't affiliated with or endorsed by oddbyte.

License: GPL-3.0 (see [`LICENSE`](../LICENSE)).

## 💛 Support

Before you support Messages, you should be aware **this app is vibecoded**. JivingJibe (what this app is based on) is not a vibe-coded project and deserves the support instead.

If you do want to support this app, please consider donating to my Monero crypto wallet and/or using my Cape referral code if you decide to switch to Cape as a carrier. This app works best with Cape!

Monero (XMR):
```
8BeLSvuyjbDF4jJxu1zNj62JBW1RBjk3f5QzvkbQyjrafqepdXiN4qxXbUtnZKnK93EdTqYefKwd6JwRV9nMyKi2CAWbJuE
```

Cape Referral:
```
PAJ3Z5A0
```
