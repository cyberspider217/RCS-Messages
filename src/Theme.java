// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.Context;
import android.content.res.Configuration;

/**
 * App themes. Each one carries a dark and a light palette plus the shape rules the view kit draws with.
 */
final class Theme {
    static final String PIX = "pixel";
    static final String NRM = "normal";
    /** Messages (fork): Material You, the default look. */
    static final String YOU = "you";

    /**
     * Not instantiable.
     */
    private Theme() {
    }

    /**
     * Tells whether the system runs in dark mode.
     * @param cx any context
     * @return true when the night mode bit is set
     */
    static boolean dark(Context cx) {
        return (cx.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
                == Configuration.UI_MODE_NIGHT_YES;
    }

    /**
     * Gives the font key a theme starts with, used when the settings hold no choice.
     * @param n the theme name
     * @return the stored font key
     */
    static String font(String n) {
        return NRM.equals(n) || YOU.equals(n) ? "sys" : "px";
    }

    /**
     * Tells whether a theme name is one this app ships.
     * @param n the theme name
     * @return true for a known name
     */
    static boolean known(String n) {
        return PIX.equals(n) || NRM.equals(n) || YOU.equals(n);
    }

    /**
     * Loads one half of a theme into the view kit, so every later view draws with it.
     * @param n  the theme name
     * @param dk true for the dark half
     */
    static void load(String n, boolean dk) {
        You.on = false;
        if (YOU.equals(n)) {
            You.load(dk);
        } else if (NRM.equals(n)) {
            if (dk) nrmDark(); else nrmLite();
            UiHelper.RAD = 18;
            UiHelper.EDG = false;
            UiHelper.PADB = 12;
            UiHelper.ROWH = 72;
            UiHelper.ROWP = 10;
            UiHelper.VEC = true;
        } else {
            if (dk) pixDark(); else pixLite();
            UiHelper.RAD = 0;
            UiHelper.EDG = true;
            UiHelper.PADB = 8;
            UiHelper.ROWH = 62;
            UiHelper.ROWP = 8;
            UiHelper.VEC = false;
        }
    }

    /** Loads the dark half of the pixel theme, the look this app started with. */
    private static void pixDark() {
        UiHelper.DEEP = 0xff121212;
        UiHelper.GROUND = 0xff1e1e1e;
        UiHelper.RAISED = 0xff2a2a2a;
        UiHelper.TEXT = 0xffffffff;
        UiHelper.DIM = 0xffa9a9a9;
        UiHelper.DIVIDER = 0xff5a5a5a;
        UiHelper.BORDER = 0xff747474;
        UiHelper.LINK = 0xffb18ad9;
        UiHelper.PRIMARY = 0xff9141ac;
        UiHelper.WARNING = 0xfffff394;
        UiHelper.ERROR = 0xffea6d54;
        UiHelper.SUCCESS = 0xff19b106;
        UiHelper.INFO = 0xff46a3d1;
        UiHelper.MINE = 0xff6c3295;
        UiHelper.MINL = 0xff8a48b6;
        UiHelper.MSMS = 0xffa052bb;
        UiHelper.MSML = 0xffb18ad9;
        UiHelper.THEM = 0xff2a2a2a;
        UiHelper.THML = 0xff5a5a5a;
        UiHelper.THMT = 0xffffffff;
    }

    /** Loads the light half of the pixel theme: paper grounds and ink text. */
    private static void pixLite() {
        UiHelper.DEEP = 0xffd9d6d0;
        UiHelper.GROUND = 0xffefede9;
        UiHelper.RAISED = 0xffffffff;
        UiHelper.TEXT = 0xff1a1a1a;
        UiHelper.DIM = 0xff5c5a56;
        UiHelper.DIVIDER = 0xffb4b0a8;
        UiHelper.BORDER = 0xff8a867e;
        UiHelper.LINK = 0xff613583;
        UiHelper.PRIMARY = 0xff613583;
        UiHelper.WARNING = 0xff7a5c00;
        UiHelper.ERROR = 0xffb3261e;
        UiHelper.SUCCESS = 0xff13651f;
        UiHelper.INFO = 0xff1a5f8a;
        UiHelper.MINE = 0xff613583;
        UiHelper.MINL = 0xff8b5fab;
        UiHelper.MSMS = 0xff7e4aa6;
        UiHelper.MSML = 0xffa97fc9;
        UiHelper.THEM = 0xffffffff;
        UiHelper.THML = 0xffffffff;
        UiHelper.THMT = 0xff1a1a1a;
    }

    /** Loads the dark half of the normal theme, which follows the stock messaging look. */
    private static void nrmDark() {
        UiHelper.DEEP = 0xff0f1113;
        UiHelper.GROUND = 0xff1b1c1e;
        UiHelper.RAISED = 0xff2d2f31;
        UiHelper.TEXT = 0xffe3e3e3;
        UiHelper.DIM = 0xffa8a8a8;
        UiHelper.DIVIDER = 0xff3c3e40;
        UiHelper.BORDER = 0xff5f6368;
        UiHelper.LINK = 0xffa8c7fa;
        UiHelper.PRIMARY = 0xff004a77;
        UiHelper.WARNING = 0xfffdd663;
        UiHelper.ERROR = 0xfff28b82;
        UiHelper.SUCCESS = 0xff81c995;
        UiHelper.INFO = 0xff8ab4f8;
        UiHelper.MINE = 0xff004a77;
        UiHelper.MINL = 0xff004a77;
        UiHelper.MSMS = 0xff3c4043;
        UiHelper.MSML = 0xff3c4043;
        UiHelper.THEM = 0xff2d2f31;
        UiHelper.THML = 0xff2d2f31;
        UiHelper.THMT = 0xffe3e3e3;
    }

    /** Loads the light half of the normal theme, which follows the stock messaging look. */
    private static void nrmLite() {
        UiHelper.DEEP = 0xffe8eaed;
        UiHelper.GROUND = 0xffffffff;
        UiHelper.RAISED = 0xfff1f3f4;
        UiHelper.TEXT = 0xff1f1f1f;
        UiHelper.DIM = 0xff5f6368;
        UiHelper.DIVIDER = 0xffdadce0;
        UiHelper.BORDER = 0xff9aa0a6;
        UiHelper.LINK = 0xff0b57d0;
        UiHelper.PRIMARY = 0xff0b57d0;
        UiHelper.WARNING = 0xff7a5900;
        UiHelper.ERROR = 0xffc5221f;
        UiHelper.SUCCESS = 0xff137333;
        UiHelper.INFO = 0xff1967d2;
        UiHelper.MINE = 0xff0b57d0;
        UiHelper.MINL = 0xff0b57d0;
        UiHelper.MSMS = 0xff44474a;
        UiHelper.MSML = 0xff44474a;
        UiHelper.THEM = 0xfff1f3f4;
        UiHelper.THML = 0xfff1f3f4;
        UiHelper.THMT = 0xff1f1f1f;
    }
}
