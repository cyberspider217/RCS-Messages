# Messages: license notice

Messages (app ID `app.kururin.messages`) is a fork of
[JivingJibe](https://oddbyte.dev/git/oddbyte/jivingjibe) by oddbyte.

- JivingJibe is GPL-2.0-or-later (see `COPYING` and `LICENSE-NOTES.md`). Its files keep
  their original SPDX headers and copyright lines.
- This fork is distributed as a whole under the **GNU GPL version 3 or later**
  (see `COPYING.GPL-3.0`), as the "or later" clause allows. GPLv3 is needed because the fork
  uses material under the Apache License 2.0 (for example Material Design icons and
  design work based on GrapheneOS Messaging), which the FSF lists as compatible with
  GPLv3 but not with GPLv2.
- New files written for this fork are `GPL-3.0-or-later`. Apache-2.0 material keeps its
  own license header and attribution; each such file is listed below.
- droidbard (GPL-2.0-or-later, links Unicorn under GPLv2) and the MLS engine's Rust crates
  keep their own licenses, see `LICENSE-NOTES.md`. When you ship an APK you must offer
  their source too.

## Apache-2.0 material in this fork

- `src/Icons.java`: icon path data from Material Icons (Round), Copyright Google LLC,
  https://github.com/google/material-design-icons, Apache License 2.0
  (https://www.apache.org/licenses/LICENSE-2.0). The surrounding code is GPL-3.0-or-later.
- Sizes, spacing and color roles of the Material You look follow GrapheneOS Messaging
  (https://github.com/GrapheneOS/Messaging, Apache-2.0); no code or assets are copied from it.
