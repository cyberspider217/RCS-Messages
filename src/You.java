// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Kururin
package dev.oddbyte.jivingjibe;

import android.app.Activity;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.ColorFilter;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PixelFormat;
import android.graphics.Rect;
import android.graphics.RectF;
import android.graphics.drawable.Drawable;
import android.os.Build;
import android.view.WindowInsetsController;

/**
 * Messages (fork) look: Material You. Reads the system's dynamic colors (Android 12+), maps them onto the
 * UiHelper palette, and holds the extra Material 3 roles the view kit doesn't have. Android 11 gets a fixed
 * blue scheme. Kept in its own file so upstream merges stay small.
 */
final class You {
    /** True while the Material You theme is loaded. */
    static boolean on;
    /** Material 3 roles that UiHelper has no slot for. */
    static int SURF, SURF_LOW, SURF_HIGH, SURF_TOP, PRI_C, ON_PRI_C, SEC_C, ON_SEC_C, ON_PRI, OUT_V;
    private static Context app;

    private You() {
    }

    /**
     * Keeps the app context so the palette can read the system colors.
     * @param cx any context
     */
    static void init(Context cx) {
        app = cx.getApplicationContext();
    }

    /**
     * Loads the Material You palette into UiHelper and the extra roles.
     * @param dk true for the dark half
     */
    static void load(boolean dk) {
        on = true;
        dark = dk;
        int[] c = Build.VERSION.SDK_INT >= 34 && app != null ? roles(dk)
                : Build.VERSION.SDK_INT >= 31 && app != null ? tones(dk) : fixed(dk);
        int pri = c[0], onPri = c[1], priC = c[2], onPriC = c[3], secC = c[4], onSecC = c[5], surf = c[6],
                surfLow = c[7], surfC = c[8], surfHigh = c[9], surfTop = c[10], onSurf = c[11], onSurfV = c[12],
                out = c[13], outV = c[14], err = c[15], sec = c[16];
        SURF = surf;
        SURF_LOW = surfLow;
        SURF_HIGH = surfHigh;
        SURF_TOP = surfTop;
        PRI_C = priC;
        ON_PRI_C = onPriC;
        SEC_C = secC;
        ON_SEC_C = onSecC;
        ON_PRI = onPri;
        OUT_V = outV;
        UiHelper.DEEP = surfC;
        UiHelper.GROUND = surf;
        UiHelper.RAISED = surfHigh;
        UiHelper.TEXT = onSurf;
        UiHelper.DIM = onSurfV;
        UiHelper.DIVIDER = outV;
        UiHelper.BORDER = out;
        UiHelper.LINK = pri;
        UiHelper.PRIMARY = pri;
        UiHelper.WARNING = dk ? 0xfffdd663 : 0xff7a5900;
        UiHelper.ERROR = err;
        UiHelper.SUCCESS = dk ? 0xff81c995 : 0xff137333;
        UiHelper.INFO = pri;
        UiHelper.MINE = pri;
        UiHelper.MINL = pri;
        UiHelper.MSMS = sec;
        UiHelper.MSML = sec;
        UiHelper.THEM = surfTop;
        UiHelper.THML = surfTop;
        UiHelper.THMT = onSurf;
        UiHelper.RAD = 20;
        UiHelper.EDG = false;
        UiHelper.PADB = 14;
        UiHelper.ROWH = 72;
        UiHelper.ROWP = 12;
        UiHelper.VEC = true;
    }

    /**
     * Reads the Android 14+ Material 3 role colors.
     * @param dk true for dark
     * @return the roles in {@link #load} order
     */
    private static int[] roles(boolean dk) {
        int[] l = {android.R.color.system_primary_light, android.R.color.system_on_primary_light,
                android.R.color.system_primary_container_light, android.R.color.system_on_primary_container_light,
                android.R.color.system_secondary_container_light, android.R.color.system_on_secondary_container_light,
                android.R.color.system_surface_light, android.R.color.system_surface_container_low_light,
                android.R.color.system_surface_container_light, android.R.color.system_surface_container_high_light,
                android.R.color.system_surface_container_highest_light, android.R.color.system_on_surface_light,
                android.R.color.system_on_surface_variant_light, android.R.color.system_outline_light,
                android.R.color.system_outline_variant_light, android.R.color.system_error_light,
                android.R.color.system_secondary_light};
        int[] d = {android.R.color.system_primary_dark, android.R.color.system_on_primary_dark,
                android.R.color.system_primary_container_dark, android.R.color.system_on_primary_container_dark,
                android.R.color.system_secondary_container_dark, android.R.color.system_on_secondary_container_dark,
                android.R.color.system_surface_dark, android.R.color.system_surface_container_low_dark,
                android.R.color.system_surface_container_dark, android.R.color.system_surface_container_high_dark,
                android.R.color.system_surface_container_highest_dark, android.R.color.system_on_surface_dark,
                android.R.color.system_on_surface_variant_dark, android.R.color.system_outline_dark,
                android.R.color.system_outline_variant_dark, android.R.color.system_error_dark,
                android.R.color.system_secondary_dark};
        int[] ids = dk ? d : l, out = new int[ids.length];
        for (int k = 0; k < ids.length; k++) out[k] = app.getColor(ids[k]);
        return out;
    }

    /**
     * Builds the roles from the Android 12 and 13 tonal palettes, the way Material 3 maps them.
     * @param dk true for dark
     * @return the roles in {@link #load} order
     */
    private static int[] tones(boolean dk) {
        if (!dk) {
            return new int[]{t(android.R.color.system_accent1_600), t(android.R.color.system_accent1_0),
                    t(android.R.color.system_accent1_100), t(android.R.color.system_accent1_900),
                    t(android.R.color.system_accent2_100), t(android.R.color.system_accent2_900),
                    t(android.R.color.system_neutral1_10), t(android.R.color.system_neutral1_50),
                    mix(t(android.R.color.system_neutral1_50), t(android.R.color.system_neutral1_100), .4f),
                    mix(t(android.R.color.system_neutral1_50), t(android.R.color.system_neutral1_100), .7f),
                    t(android.R.color.system_neutral1_100), t(android.R.color.system_neutral1_900),
                    t(android.R.color.system_neutral2_700), t(android.R.color.system_neutral2_500),
                    t(android.R.color.system_neutral2_200), 0xffba1a1a, t(android.R.color.system_accent2_600)};
        }
        return new int[]{t(android.R.color.system_accent1_200), t(android.R.color.system_accent1_800),
                t(android.R.color.system_accent1_700), t(android.R.color.system_accent1_100),
                t(android.R.color.system_accent2_700), t(android.R.color.system_accent2_100),
                t(android.R.color.system_neutral1_900), t(android.R.color.system_neutral1_900),
                mix(t(android.R.color.system_neutral1_900), t(android.R.color.system_neutral1_800), .5f),
                t(android.R.color.system_neutral1_800),
                mix(t(android.R.color.system_neutral1_800), t(android.R.color.system_neutral1_700), .5f),
                t(android.R.color.system_neutral1_100), t(android.R.color.system_neutral2_200),
                t(android.R.color.system_neutral2_400), t(android.R.color.system_neutral2_700), 0xffffb4ab,
                t(android.R.color.system_accent2_200)};
    }

    /**
     * A fixed blue Material 3 scheme for Android 11, which has no dynamic colors.
     * @param dk true for dark
     * @return the roles in {@link #load} order
     */
    private static int[] fixed(boolean dk) {
        return dk ? new int[]{0xffaac7ff, 0xff0a305f, 0xff284777, 0xffd6e3ff, 0xff3e4759, 0xffdae2f9, 0xff111318,
                0xff191c20, 0xff1d2024, 0xff282a2f, 0xff33353a, 0xffe2e2e9, 0xffc4c6d0, 0xff8e9099, 0xff44474e,
                0xffffb4ab, 0xffbec6dc}
                : new int[]{0xff415f91, 0xffffffff, 0xffd6e3ff, 0xff001b3e, 0xffdae2f9, 0xff131c2b, 0xfff9f9ff,
                0xfff3f3fa, 0xffededf4, 0xffe7e8ee, 0xffe2e2e9, 0xff191c20, 0xff44474e, 0xff74777f, 0xffc4c6d0,
                0xffba1a1a, 0xff565f71};
    }

    private static int t(int id) {
        return app.getColor(id);
    }

    /**
     * Blends two colors.
     * @param a the first color
     * @param b the second color
     * @param f how much of b, 0 to 1
     * @return the blend
     */
    static int mix(int a, int b, float f) {
        return Color.rgb(Math.round(Color.red(a) + (Color.red(b) - Color.red(a)) * f),
                Math.round(Color.green(a) + (Color.green(b) - Color.green(a)) * f),
                Math.round(Color.blue(a) + (Color.blue(b) - Color.blue(a)) * f));
    }

    /**
     * Sets dark status and navigation bar icons on a light theme.
     * @param ac the activity, after UiHelper.window
     * @param dk true for the dark half
     */
    static void bars(Activity ac, boolean dk) {
        if (!on) return;
        ac.getWindow().setNavigationBarColor(UiHelper.DEEP);
        ac.getWindow().setStatusBarColor(UiHelper.DEEP);
        WindowInsetsController wc = ac.getWindow().getInsetsController();
        if (wc == null) return;
        int m = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
        wc.setSystemBarsAppearance(dk ? 0 : m, m);
    }

    /**
     * Turns an avatar fill into a soft tone of the same hue, like Material You avatars.
     * @param fill the fill the app picked for the contact
     * @return {container, on container}
     */
    static int[] avatar(int fill) {
        float[] h = new float[3];
        Color.colorToHSV(fill, h);
        boolean dk = Theme.dark(app);
        float s = Math.min(h[1], .45f);
        int bg = Color.HSVToColor(new float[]{h[0], dk ? Math.min(h[1], .5f) : s * .55f, dk ? .45f : .93f});
        int fg = Color.HSVToColor(new float[]{h[0], dk ? .12f : Math.max(.5f, h[1]), dk ? .95f : .38f});
        return new int[]{bg, fg};
    }

    // ---------------------------------------------------------------- view builders (UiHelper delegates here)

    private static boolean dark;

    /**
     * Places a dropdown menu like Material 3: under its anchor, right-aligned when the anchor sits on the
     * right (the overflow button), instead of the chat-row position.
     * @param lp the menu params, already set for a chat row
     * @param rw the anchor
     * @param fr the frame that holds the menu
     * @param dn the anchor bottom inside the frame
     */
    static void anchor(android.widget.FrameLayout.LayoutParams lp, android.view.View rw, android.view.View fr, int dn) {
        if (!on) return;
        int[] a = new int[2], b = new int[2];
        rw.getLocationInWindow(a);
        fr.getLocationInWindow(b);
        int cx = a[0] - b[0] + rw.getWidth() / 2;
        if (cx < fr.getWidth() / 2) return;
        int gap = b[0] + fr.getWidth() - fr.getPaddingRight() - (a[0] + rw.getWidth());
        lp.gravity = android.view.Gravity.TOP | android.view.Gravity.END;
        lp.setMarginStart(0);
        lp.setMarginEnd(Math.max(dp(fr.getContext(), 8), gap));
    }

    /**
     * Turns a notice into a Material 3 snackbar: bottom of the screen, inverse colors, rounded.
     * @param host the notice frame
     * @param nb   the notice
     * @param tx   its text
     */
    static void snack(android.widget.FrameLayout host, android.widget.LinearLayout nb, android.widget.TextView tx) {
        if (!on) return;
        Context cx = host.getContext();
        android.view.ViewGroup.LayoutParams hp = host.getLayoutParams();
        if (hp instanceof android.widget.FrameLayout.LayoutParams) {
            android.widget.FrameLayout.LayoutParams fp = (android.widget.FrameLayout.LayoutParams) hp;
            fp.width = -1;
            fp.gravity = android.view.Gravity.BOTTOM;
            fp.setMargins(dp(cx, 12), 0, dp(cx, 12), dp(cx, 88));
            host.setLayoutParams(fp);
        }
        ((android.widget.FrameLayout.LayoutParams) nb.getLayoutParams()).gravity = android.view.Gravity.BOTTOM;
        int bg = UiHelper.TEXT, fg = SURF, act = dark ? ON_PRI : PRI_C;
        nb.setBackground(round(cx, bg, 12));
        nb.setElevation(dp(cx, 6));
        nb.setPadding(dp(cx, 16), dp(cx, 4), dp(cx, 4), dp(cx, 4));
        nb.setMinimumHeight(dp(cx, 48));
        tx.setTextColor(fg);
        UiHelper.size(tx, 14);
        tx.setPadding(0, dp(cx, 10), 0, dp(cx, 10));
        for (int k = 0; k < nb.getChildCount(); k++) {
            android.view.View c = nb.getChildAt(k);
            if (!(c instanceof UiHelper.Press) || c == tx) continue;
            UiHelper.Press p = (UiHelper.Press) c;
            if (p.getText().length() > 0) {
                p.setTextColor(act);
                p.setTypeface(medium());
            } else {
                p.glyphColors(fg);
            }
        }
    }

    static int dp(Context cx, float v) {
        return Math.round(v * cx.getResources().getDisplayMetrics().density);
    }

    /** The medium (500) weight of the regular face, for titles and labels. */
    static android.graphics.Typeface medium() {
        return android.graphics.Typeface.create(UiHelper.font(false), 500, false);
    }

    /**
     * A rounded fill.
     * @param fill the color
     * @param r    the radius in dp, applied to every corner
     */
    static android.graphics.drawable.GradientDrawable round(Context cx, int fill, float r) {
        android.graphics.drawable.GradientDrawable g = new android.graphics.drawable.GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(cx, r));
        return g;
    }

    /**
     * Wraps a background in a press ripple.
     * @param bg   the background, or null for a bare ripple
     * @param mask the ripple bounds when bg is null, or null for unbounded
     */
    static android.graphics.drawable.RippleDrawable ripple(Drawable bg, Drawable mask) {
        int t = UiHelper.TEXT;
        return new android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(
                Color.argb(0x1f, Color.red(t), Color.green(t), Color.blue(t))), bg, mask);
    }

    /** Material 3 list row for the chat list: avatar, name over preview, time and an unread dot. */
    static android.widget.LinearLayout listRow(Context cx, android.view.View lead, String title, CharSequence preview,
            android.view.View mark, String time, int count, Runnable go, Runnable hold) {
        boolean hot = count > 0;
        android.widget.LinearLayout rw = UiHelper.across(cx);
        rw.setMinimumHeight(dp(cx, 76));
        rw.setPadding(dp(cx, 16), dp(cx, 10), dp(cx, 20), dp(cx, 10));
        rw.setBackground(ripple(new android.graphics.drawable.ColorDrawable(0), new android.graphics.drawable.ColorDrawable(0xffffffff)));
        rw.addView(lead, new android.widget.LinearLayout.LayoutParams(dp(cx, 48), dp(cx, 48)));
        android.widget.LinearLayout tx = UiHelper.column(cx);
        tx.setPadding(dp(cx, 16), 0, dp(cx, 8), 0);
        android.widget.TextView tt = UiHelper.line(cx, title, UiHelper.TEXT, hot);
        UiHelper.size(tt, 17);
        android.widget.LinearLayout top = UiHelper.across(cx);
        top.addView(tt, new android.widget.LinearLayout.LayoutParams(0, -2, 1f));
        android.widget.TextView tm = UiHelper.text(cx, time, hot ? UiHelper.PRIMARY : UiHelper.DIM, false);
        tm.setTypeface(medium());
        UiHelper.size(tm, 13);
        tm.setFontFeatureSettings("tnum");
        tm.setSingleLine(true);
        android.widget.LinearLayout.LayoutParams tp = new android.widget.LinearLayout.LayoutParams(-2, -2);
        tp.setMarginStart(dp(cx, 8));
        top.addView(tm, tp);
        if (hot) {
            android.view.View dot = new android.view.View(cx);
            android.graphics.drawable.GradientDrawable g = new android.graphics.drawable.GradientDrawable();
            g.setShape(android.graphics.drawable.GradientDrawable.OVAL);
            g.setColor(UiHelper.PRIMARY);
            dot.setBackground(g);
            android.widget.LinearLayout.LayoutParams dl = new android.widget.LinearLayout.LayoutParams(dp(cx, 10), dp(cx, 10));
            dl.setMarginStart(dp(cx, 8));
            top.addView(dot, dl);
        }
        tx.addView(top, new android.widget.LinearLayout.LayoutParams(-1, -2));
        if (mark != null || preview != null && preview.length() > 0) {
            android.widget.LinearLayout pl = UiHelper.across(cx);
            if (mark != null) {
                android.view.ViewGroup.LayoutParams op = mark.getLayoutParams();
                android.widget.LinearLayout.LayoutParams lp = op == null ? new android.widget.LinearLayout.LayoutParams(-2, -2)
                        : new android.widget.LinearLayout.LayoutParams(op.width, op.height);
                lp.setMarginEnd(dp(cx, 6));
                pl.addView(mark, lp);
            }
            android.widget.TextView pv = UiHelper.line(cx, preview, hot ? UiHelper.TEXT : UiHelper.DIM, hot);
            UiHelper.size(pv, 15);
            pl.addView(pv, new android.widget.LinearLayout.LayoutParams(0, -2, 1f));
            android.widget.LinearLayout.LayoutParams pp = new android.widget.LinearLayout.LayoutParams(-1, -2);
            pp.topMargin = dp(cx, 4);
            tx.addView(pl, pp);
        }
        rw.addView(tx, new android.widget.LinearLayout.LayoutParams(0, -2, 1f));
        rw.setOnClickListener(v -> go.run());
        if (hold != null) rw.setOnLongClickListener(v -> {
            hold.run();
            return true;
        });
        return rw;
    }

    /** Material 3 top app bar: a large plain title on a root screen, a back arrow and a title elsewhere. */
    static android.widget.LinearLayout bar(Context cx, Runnable back, String backName, android.view.View lead, String title,
            android.view.View... acts) {
        android.widget.LinearLayout rw = UiHelper.across(cx);
        rw.setMinimumHeight(dp(cx, back == null ? 72 : 64));
        rw.setPadding(back == null ? dp(cx, 20) : dp(cx, 4), 0, dp(cx, 4), 0);
        if (back != null) rw.addView(UiHelper.iconButton(cx, "back", backName, 0, UiHelper.TEXT, back));
        if (lead != null) {
            android.widget.LinearLayout.LayoutParams lp = new android.widget.LinearLayout.LayoutParams(-2, -2);
            lp.setMarginStart(dp(cx, 4));
            lp.setMarginEnd(dp(cx, 12));
            rw.addView(lead, lp);
        }
        android.widget.TextView t = UiHelper.line(cx, title, UiHelper.TEXT, false);
        UiHelper.size(t, back == null ? 26 : 19);
        if (back != null) t.setTypeface(medium());
        t.setAccessibilityHeading(true);
        rw.addView(t, new android.widget.LinearLayout.LayoutParams(0, -2, 1f));
        for (android.view.View a : acts) rw.addView(a);
        return rw;
    }

    /** Material 3 extended floating action button, e.g. "Start chat". */
    static UiHelper.Press efab(Context cx, String label, String glyph, Runnable go) {
        UiHelper.Press b = new UiHelper.Press(cx);
        b.setText(label);
        b.setTextColor(ON_PRI_C);
        b.setTypeface(medium());
        UiHelper.size(b, 16);
        b.setBackground(ripple(round(cx, PRI_C, 16), null));
        b.setPadding(dp(cx, 16), 0, dp(cx, 20), 0);
        b.setMinHeight(dp(cx, 56));
        b.setMinimumHeight(dp(cx, 56));
        b.setElevation(dp(cx, 3));
        b.glyph(new UiHelper.Glyph(cx, glyph, ON_PRI_C, 1), ON_PRI_C, ON_PRI_C);
        b.setCompoundDrawablePadding(dp(cx, 12));
        b.setOnClickListener(v -> go.run());
        return b;
    }

    /** Material 3 filled (or tonal) button. */
    static UiHelper.Press button(Context cx, String label, String glyph, int fill, Runnable go) {
        UiHelper.Press b = new UiHelper.Press(cx);
        boolean pri = fill == UiHelper.PRIMARY;
        int bg = pri ? UiHelper.PRIMARY : fill == UiHelper.RAISED ? SEC_C : fill;
        int tc = pri ? ON_PRI : fill == UiHelper.RAISED ? ON_SEC_C : UiHelper.onf(bg);
        b.setText(label);
        b.setTextColor(tc);
        b.setTypeface(medium());
        UiHelper.size(b, 15);
        b.setBackground(ripple(round(cx, bg, 100), null));
        b.setPadding(dp(cx, 24), dp(cx, 10), dp(cx, 24), dp(cx, 10));
        b.setMinHeight(dp(cx, 44));
        if (glyph != null) b.glyph(new UiHelper.Glyph(cx, glyph, tc, 1), tc, tc);
        b.setOnClickListener(v -> go.run());
        return b;
    }

    /** Material 3 assist chip. */
    static UiHelper.Press chip(Context cx, String label, int fill, Runnable go) {
        UiHelper.Press b = button(cx, label, null, fill, go);
        UiHelper.size(b, 14);
        b.setBackground(ripple(round(cx, fill == UiHelper.PRIMARY ? PRI_C : SEC_C, 8), null));
        b.setTextColor(fill == UiHelper.PRIMARY ? ON_PRI_C : ON_SEC_C);
        b.setPadding(dp(cx, 16), dp(cx, 6), dp(cx, 16), dp(cx, 6));
        b.setMinHeight(dp(cx, 32));
        b.setMinimumHeight(dp(cx, 32));
        return b;
    }

    /** Material 3 floating action button with an icon. */
    static void fab(UiHelper.Press b, Context cx, String glyph) {
        b.setBackground(ripple(round(cx, PRI_C, 16), null));
        b.setElevation(dp(cx, 3));
        b.glyph(new UiHelper.Glyph(cx, glyph, ON_PRI_C, 1), ON_PRI_C, ON_PRI_C);
        b.setMinWidth(dp(cx, 56));
        b.setMinimumWidth(dp(cx, 56));
        b.setMinHeight(dp(cx, 56));
        b.setMinimumHeight(dp(cx, 56));
    }

    /** Material 3 text field look: a filled pill without a border. */
    static void field(android.widget.EditText ed) {
        Context cx = ed.getContext();
        ed.setBackground(round(cx, SURF_HIGH, 24));
        ed.setPadding(dp(cx, 18), dp(cx, 12), dp(cx, 18), dp(cx, 12));
        ed.setMinHeight(dp(cx, 48));
    }

    /** Material 3 menu surface. */
    static void menu(android.widget.LinearLayout mn) {
        Context cx = mn.getContext();
        mn.setBackground(round(cx, SURF_HIGH, 16));
        mn.setElevation(dp(cx, 3));
        mn.setPadding(0, dp(cx, 8), 0, dp(cx, 8));
        for (int k = 0; k < mn.getChildCount(); k++) {
            android.view.View it = mn.getChildAt(k);
            it.setMinimumHeight(dp(cx, 48));
            if (it instanceof android.widget.TextView) ((android.widget.TextView) it).setMinHeight(dp(cx, 48));
            it.setPadding(dp(cx, 16), 0, dp(cx, 28), 0);
            it.setBackground(ripple(null, new android.graphics.drawable.ColorDrawable(0xffffffff)));
        }
    }

    /** Material 3 dialog surface. */
    static void panel(android.widget.LinearLayout bx, android.widget.TextView title) {
        Context cx = bx.getContext();
        bx.setBackground(round(cx, SURF_HIGH, 28));
        bx.setPadding(dp(cx, 24), dp(cx, 24), dp(cx, 24), dp(cx, 16));
        title.setTypeface(UiHelper.font(false));
        UiHelper.size(title, 22);
        title.setPadding(0, 0, 0, dp(cx, 16));
    }

    /** Material 3 filter chip look for a folder tab. */
    static void tab(android.widget.TextView tv, boolean on) {
        Context cx = tv.getContext();
        android.graphics.drawable.GradientDrawable g = round(cx, on ? SEC_C : 0, 8);
        if (!on) g.setStroke(dp(cx, 1), OUT_V);
        tv.setBackground(ripple(g, null));
        tv.setTextColor(new android.content.res.ColorStateList(new int[][]{{}}, new int[]{on ? ON_SEC_C : UiHelper.DIM}));
        tv.setTypeface(medium());
        UiHelper.size(tv, 14);
        tv.setMinHeight(dp(cx, 32));
        tv.setMinimumHeight(dp(cx, 32));
        tv.setPadding(dp(cx, 16), 0, dp(cx, 16), 0);
    }

    /** Material 3 switch, drawn into the 44 square the kit measures. */
    static void toggle(Canvas c, android.view.View v, boolean on, float pos, Paint pt) {
        Context cx = v.getContext();
        float w = dp(cx, 46), h = dp(cx, 28);
        float x = (v.getWidth() - w) / 2f, y = (v.getHeight() - h) / 2f, mid = v.getHeight() / 2f;
        pt.setAntiAlias(true);
        pt.setStyle(Paint.Style.FILL);
        pt.setColor(on ? UiHelper.PRIMARY : SURF_TOP);
        c.drawRoundRect(x, y, x + w, y + h, h / 2f, h / 2f, pt);
        if (!on) {
            pt.setStyle(Paint.Style.STROKE);
            pt.setStrokeWidth(dp(cx, 2));
            pt.setColor(UiHelper.BORDER);
            c.drawRoundRect(x + dp(cx, 1), y + dp(cx, 1), x + w - dp(cx, 1), y + h - dp(cx, 1), h / 2f, h / 2f, pt);
            pt.setStyle(Paint.Style.FILL);
        }
        float r = dp(cx, 8) + pos * dp(cx, 4);
        float l = x + h / 2f, rr = x + w - h / 2f;
        pt.setColor(on ? ON_PRI : UiHelper.BORDER);
        c.drawCircle(l + pos * (rr - l), mid, r, pt);
    }

    /**
     * Chat screen: the message list sits on the rounded sheet, and the composer continues it.
     * @param list the list frame
     * @param cmp  the composer
     */
    static void chatSheet(android.view.View list, android.view.View cmp) {
        if (!on) return;
        sheet(list);
        cmp.setBackgroundColor(SURF);
    }

    /**
     * Chat screen: the round send / voice button.
     * @param b   the button
     * @param rcs true for an RCS chat (primary), false for SMS (secondary container)
     */
    static void send(UiHelper.Press b, boolean rcs) {
        if (!on) return;
        Context cx = b.getContext();
        android.graphics.drawable.GradientDrawable g = new android.graphics.drawable.GradientDrawable();
        g.setShape(android.graphics.drawable.GradientDrawable.OVAL);
        g.setColor(rcs ? UiHelper.PRIMARY : SEC_C);
        b.setBackground(ripple(g, null));
        b.setElevation(0);
        Object gl = b.getTag(0x7f0f0002);
        int ink = rcs ? ON_PRI : ON_SEC_C;
        if (gl instanceof UiHelper.Glyph) ((UiHelper.Glyph) gl).color(ink);
        b.glyphColors(ink);
        b.setMinWidth(dp(cx, 48));
        b.setMinimumWidth(dp(cx, 48));
        b.setMinHeight(dp(cx, 48));
        b.setMinimumHeight(dp(cx, 48));
    }

    /**
     * Paints the window frame: the top bar color, with the strip under the content (the nav bar area) in
     * the sheet color so the sheet looks like it runs to the bottom edge.
     * @param fr the root frame
     * @param h  the bottom inset in px
     */
    static void bottom(android.view.View fr, int h) {
        if (!on) return;
        android.graphics.drawable.LayerDrawable ld = new android.graphics.drawable.LayerDrawable(new Drawable[]{
                new android.graphics.drawable.ColorDrawable(UiHelper.DEEP), new android.graphics.drawable.ColorDrawable(SURF)});
        ld.setLayerGravity(1, android.view.Gravity.BOTTOM | android.view.Gravity.FILL_HORIZONTAL);
        ld.setLayerHeight(1, Math.max(h, 0));
        fr.setBackground(ld);
    }

    /**
     * Gives a view the Material You sheet look: the surface color, rounded top corners that clip the content.
     * @param v the content frame under the top bar
     */
    static void sheet(android.view.View v) {
        if (!on) return;
        Context cx = v.getContext();
        float r = dp(cx, 28);
        v.setBackground(new Sheet(cx, SURF));
        v.setOutlineProvider(new android.view.ViewOutlineProvider() {
            @Override
            public void getOutline(android.view.View w, android.graphics.Outline o) {
                o.setRoundRect(0, 0, w.getWidth(), w.getHeight() + Math.round(r), r);
            }
        });
        v.setClipToOutline(true);
    }

    /**
     * A rounded sheet: the content surface that sits under the top bar, rounded at the top.
     */
    static final class Sheet extends Drawable {
        private final Paint pt = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final float r;

        /**
         * @param cx   any context
         * @param fill the sheet color
         */
        Sheet(Context cx, int fill) {
            pt.setColor(fill);
            r = 28 * cx.getResources().getDisplayMetrics().density;
        }

        @Override
        public void draw(Canvas c) {
            Rect b = getBounds();
            Path p = new Path();
            p.addRoundRect(new RectF(b), new float[]{r, r, r, r, 0, 0, 0, 0}, Path.Direction.CW);
            c.drawPath(p, pt);
        }

        @Override
        public void setAlpha(int a) {
            pt.setAlpha(a);
        }

        @Override
        public void setColorFilter(ColorFilter cf) {
            pt.setColorFilter(cf);
        }

        @Override
        public int getOpacity() {
            return PixelFormat.TRANSLUCENT;
        }
    }
}
