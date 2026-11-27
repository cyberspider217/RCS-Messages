# License notes

JivingJibe is GPL-2.0-or-later. Each source file has a SPDX-License-Identifier and a copyright line.

## Pixel Operator

The Pixel Operator fonts in `assets/fonts/` are by Jayvee Enaguas, released under CC0 1.0. The full text is in `assets/fonts/pixel_operator_cc0.txt`.

## droidbard

droidbard is GPL-2.0-or-later and isn't stored in this repo. The build clones it from https://oddbyte.dev/git/oddbyte/droidbard.git. It links Unicorn (GPLv2), see droidbard's LICENSE-NOTES.md. When you ship an APK, you must offer the droidbard and Unicorn source along with it.

## MLS engine

`mls/` links mls-rs and its crates (Apache-2.0 / MIT) plus other crates from crates.io. `mls/Cargo.lock` pins the exact versions. Each crate keeps its own license, and you must ship their notices with an APK.
