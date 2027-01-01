// SPDX-License-Identifier: GPL-2.0-or-later
// Messages (fork): custom colors for sent message bubbles (encrypted RCS, RCS, SMS/MMS), app-wide and per chat,
// w/ a color wheel picker that also takes HEX and R/G/B/A numbers.
package dev.oddbyte.jivingjibe;

import android.app.Dialog;
import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Shader;
import android.graphics.drawable.GradientDrawable;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.SeekBar;
import android.widget.TextView;

import java.util.Locale;

/**
 * Sent bubble colors. A chat's own color wins over the app-wide color, which wins over the theme's color.
 * Stored in the app prefs as ARGB ints: "bubble_color_<kind>" (app-wide) and "bubble_color_<kind>:<thread id>"
 * (one chat). No key = the theme's color.
 */
final class BubbleColors {
    static final int ENCRYPTED = 0, RCS = 1, SMS = 2;
    static final String[] TITLES = {"Encrypted RCS messages", "RCS messages", "SMS/MMS messages"};
    /** Text color kinds: TEXT + a bubble kind. */
    static final int TEXT = 3;
    private static final String[] KEYS = {"encrypted", "rcs", "sms", "encrypted_text", "rcs_text", "sms_text"};
    /** Goes up whenever a color changes, so open chats redraw their bubbles. */
    static volatile int version;

    private BubbleColors() {
    }

    /** The kind of a sent message by how it went out (Db.W* values). */
    static int kindOf(int wire) {
        if (wire == Db.WMLS || wire == Db.WETF) return ENCRYPTED;
        if (wire == Db.WSMS || wire == Db.WMMS) return SMS;
        return RCS;
    }

    private static SharedPreferences prefs(Context cx) {
        return cx.getSharedPreferences(Cid.PRF, 0);
    }

    private static String key(int kind, long thread) {
        return "bubble_color_" + KEYS[kind] + (thread == 0 ? "" : ":" + thread);
    }

    /** A color set right here (app-wide for thread 0, else just that chat), or null. */
    static Integer stored(Context cx, int kind, long thread) {
        SharedPreferences sp = prefs(cx);
        String k = key(kind, thread);
        return sp.contains(k) ? sp.getInt(k, 0) : null;
    }

    /** The color a sent bubble uses in this chat, or null for the theme's color. */
    static Integer color(Context cx, int kind, long thread) {
        Integer own = thread == 0 ? null : stored(cx, kind, thread);
        return own != null ? own : stored(cx, kind, 0);
    }

    static void set(Context cx, int kind, long thread, Integer argb) {
        SharedPreferences.Editor ed = prefs(cx).edit();
        if (argb == null) ed.remove(key(kind, thread));
        else ed.putInt(key(kind, thread), argb);
        ed.apply();
        version++;
    }

    /** The text color of a sent bubble in this chat, or null for automatic (theme / black or white). */
    static Integer textColor(Context cx, int kind, long thread) {
        return color(cx, TEXT + kind, thread);
    }

    /** The text color a sent bubble ends up with: picked, or black / white for a picked bubble, or the theme's. */
    static int shownText(Context cx, int kind, long thread) {
        Integer text = textColor(cx, kind, thread), bubble = color(cx, kind, thread);
        return text != null ? text : bubble != null ? ink(bubble) : kind == SMS ? You.SMS_INK : You.RCS_INK;
    }

    /** True when this chat has any color of its own. */
    static boolean chatHasOwn(Context cx, long thread) {
        for (int k = 0; k < KEYS.length; k++) if (stored(cx, k, thread) != null) return true;
        return false;
    }

    /** Black or white text, whichever reads better on the bubble (see-through bubbles count the chat behind). */
    static int ink(int argb) {
        int bg = UiHelper.DEEP;
        float a = Color.alpha(argb) / 255f;
        float r = (Color.red(argb) * a + Color.red(bg) * (1 - a)) / 255f;
        float g = (Color.green(argb) * a + Color.green(bg) * (1 - a)) / 255f;
        float b = (Color.blue(argb) * a + Color.blue(bg) * (1 - a)) / 255f;
        double lum = .2126 * lin(r) + .7152 * lin(g) + .0722 * lin(b);
        // pick the higher contrast ratio
        return (lum + .05) / .05 > 1.05 / (lum + .05) ? 0xff000000 : 0xffffffff;
    }

    private static double lin(float c) {
        return c <= .04045 ? c / 12.92 : Math.pow((c + .055) / 1.055, 2.4);
    }

    static String hex(int argb) {
        return Color.alpha(argb) == 255 ? String.format(Locale.US, "#%06X", argb & 0xffffff)
                : String.format(Locale.US, "#%06X%02X", argb & 0xffffff, Color.alpha(argb));
    }

    /** Reads #RGB, #RRGGBB or #RRGGBBAA (the # is optional). */
    static Integer parseHex(String text) {
        String s = text.trim();
        if (s.startsWith("#")) s = s.substring(1);
        try {
            if (s.length() == 3) s = "" + s.charAt(0) + s.charAt(0) + s.charAt(1) + s.charAt(1) + s.charAt(2) + s.charAt(2);
            if (s.length() == 6) return 0xff000000 | Integer.parseInt(s, 16);
            if (s.length() == 8) {
                long v = Long.parseLong(s, 16);
                int rgb = (int) (v >> 8) & 0xffffff, alpha = (int) (v & 0xff);
                return (alpha << 24) | rgb;
            }
        } catch (NumberFormatException ignored) {
        }
        return null;
    }

    // ------------------------------------------------------------------ settings rows

    /** Short names for the rows and the editor. */
    static final String[] NAMES = {"Encrypted RCS", "RCS", "SMS/MMS"};
    /** What each sample bubble says. */
    private static final String[] SAMPLES = {"Encrypted RCS message", "RCS message", "SMS/MMS message"};

    /** The bubble color a chat (or the app, thread 0) falls back to when it has none of its own. */
    private static int inheritedBubble(Context cx, int kind, long thread) {
        Integer app = thread == 0 ? null : stored(cx, kind, 0);
        return app != null ? app : themeColor(kind);
    }

    /** The text color for a bubble when no text color is set here. */
    private static int inheritedText(Context cx, int kind, long thread, Integer bubbleHere) {
        Integer appText = thread == 0 ? null : stored(cx, TEXT + kind, 0);
        if (appText != null) return appText;
        Integer bubble = bubbleHere != null ? bubbleHere : thread == 0 ? null : stored(cx, kind, 0);
        return bubble != null ? ink(bubble) : kind == SMS ? You.SMS_INK : You.RCS_INK;
    }

    /**
     * Adds the message color section: a preview of the three sent bubbles, one row per message type (its sample
     * bubble shows the bubble and text colors together), and Reset colors when anything is custom.
     * @param cx     the activity
     * @param page   the page column
     * @param thread 0 for the app-wide colors, else the chat
     * @param redraw redraws the page after a change
     */
    static void addRows(Context cx, LinearLayout page, long thread, Runnable redraw) {
        // the preview sits in a FrameLayout so the settings card styling leaves it alone
        FrameLayout holder = new FrameLayout(cx);
        LinearLayout preview = UiHelper.column(cx);
        preview.setGravity(Gravity.END);
        preview.setBackground(You.round(cx, UiHelper.DEEP, 24));
        preview.setPadding(You.dp(cx, 16), You.dp(cx, 16), You.dp(cx, 16), You.dp(cx, 16));
        for (int k = 0; k < 3; k++) {
            TextView bubble = sample(cx, SAMPLES[k], shownBubble(cx, k, thread), shownText(cx, k, thread), 16);
            if (You.tails(cx)) You.tailOn(bubble, true, 20); // like the chat, when Bubble tails is on
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, -2);
            if (k > 0) lp.topMargin = You.dp(cx, 6);
            preview.addView(bubble, lp);
        }
        FrameLayout.LayoutParams pp = new FrameLayout.LayoutParams(-1, -2);
        pp.setMargins(You.dp(cx, 16), You.dp(cx, 4), You.dp(cx, 16), You.dp(cx, 8));
        holder.addView(preview, pp);
        page.addView(holder);
        shownPreview = new java.lang.ref.WeakReference<>(preview);

        boolean anyCustom = false;
        for (int kind = 0; kind < 3; kind++) {
            int k = kind;
            Integer bubbleHere = stored(cx, k, thread), textHere = stored(cx, TEXT + k, thread);
            anyCustom |= bubbleHere != null || textHere != null;
            String value = bubbleHere != null && textHere != null ? "Custom bubble and text"
                    : bubbleHere != null ? "Custom bubble" : textHere != null ? "Custom text"
                    : thread != 0 && (stored(cx, k, 0) != null || stored(cx, TEXT + k, 0) != null) ? "Same as app"
                    : "Default";
            TextView chip = sample(cx, "Aa", shownBubble(cx, k, thread), shownText(cx, k, thread), 14);
            chip.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            page.addView(UiHelper.row(cx, NAMES[k], value, chip, () -> edit(cx, k, thread, redraw)));
        }
        if (anyCustom) {
            page.addView(UiHelper.row(cx, "Reset colors", thread == 0 ? "Back to the theme's colors" : "Back to the app's colors",
                    null, () -> {
                        for (int k = 0; k < 3; k++) {
                            set(cx, k, thread, null);
                            set(cx, TEXT + k, thread, null);
                        }
                        redraw.run();
                    }));
        }
    }

    /** The preview card on screen, so the Bubble tails switch can update it in place (no page rebuild = no jump). */
    private static java.lang.ref.WeakReference<LinearLayout> shownPreview;

    /** Adds or removes the tails on the preview bubbles on screen, to match the Bubble tails switch. */
    static void updatePreviewTails(Context cx) {
        LinearLayout preview = shownPreview == null ? null : shownPreview.get();
        if (preview == null) return;
        boolean on = You.tails(cx);
        for (int k = 0; k < preview.getChildCount(); k++) {
            View bubble = preview.getChildAt(k);
            if (on) You.tailOn(bubble, true, 20);
            else You.tailOff(bubble);
        }
    }

    /** The bubble color shown for a kind here. */
    static int shownBubble(Context cx, int kind, long thread) {
        Integer c = color(cx, kind, thread);
        return c != null ? c : themeColor(kind);
    }

    /** The theme's own color for a kind (what you get w/o a custom color). */
    static int themeColor(int kind) {
        return kind == SMS ? UiHelper.MSMS : UiHelper.MINE;
    }

    /** A small sent bubble in the given colors. */
    private static TextView sample(Context cx, String text, int bubble, int ink, float sp) {
        TextView t = UiHelper.text(cx, text, ink, false);
        You.size(t, sp);
        boolean small = sp < 15;
        t.setPadding(You.dp(cx, small ? 12 : 16), You.dp(cx, small ? 6 : 10), You.dp(cx, small ? 12 : 16), You.dp(cx, small ? 6 : 10));
        GradientDrawable d = new GradientDrawable();
        d.setCornerRadius(You.dp(cx, small ? 14 : 20));
        d.setColor(bubble);
        t.setBackground(d);
        return t;
    }

    // ------------------------------------------------------------------ editor

    /**
     * Edits one message type's colors in one dialog: a preview bubble, Bubble / Text tabs, and one color picker
     * (wheel, brightness, opacity, HEX, red / green / blue / alpha) for the chosen tab.
     */
    private static void edit(Context cx, int kind, long thread, Runnable redraw) {
        Integer[] bubbleHere = {stored(cx, kind, thread)}, textHere = {stored(cx, TEXT + kind, thread)};
        int[] tab = {0}; // 0 bubble, 1 text
        float[] hsv = new float[3];
        int[] alpha = {255};
        boolean[] syncing = {false};

        LinearLayout body = UiHelper.column(cx);
        body.setGravity(Gravity.CENTER_HORIZONTAL);

        // preview on the chat background, so see-through colors look right
        FrameLayout stage = new FrameLayout(cx);
        stage.setBackground(You.round(cx, UiHelper.DEEP, 20));
        stage.setPadding(You.dp(cx, 16), You.dp(cx, 16), You.dp(cx, 16), You.dp(cx, 16));
        TextView preview = sample(cx, "This is how your messages look", 0, 0, 16);
        GradientDrawable pbg = (GradientDrawable) preview.getBackground();
        if (You.tails(cx)) You.tailOn(preview, true, 20);
        stage.addView(preview, new FrameLayout.LayoutParams(-2, -2, Gravity.END));
        body.addView(stage, new LinearLayout.LayoutParams(-1, -2));

        LinearLayout tabs = UiHelper.across(cx);
        TextView bubbleTab = tab(cx, "Bubble"), textTab = tab(cx, "Text");
        LinearLayout.LayoutParams tl = new LinearLayout.LayoutParams(0, You.dp(cx, 40), 1f);
        tabs.addView(bubbleTab, tl);
        LinearLayout.LayoutParams tr = new LinearLayout.LayoutParams(0, You.dp(cx, 40), 1f);
        tr.setMarginStart(You.dp(cx, 8));
        tabs.addView(textTab, tr);
        body.addView(tabs, full(cx, 16));

        Wheel wheel = new Wheel(cx);
        int ws = You.dp(cx, 200);
        LinearLayout.LayoutParams wl = new LinearLayout.LayoutParams(ws, ws);
        wl.topMargin = You.dp(cx, 12);
        body.addView(wheel, wl);

        SeekBar bright = slider(cx, 100), opacity = slider(cx, 255);
        body.addView(label(cx, "Brightness"), full(cx, 8));
        body.addView(bright, full(cx, 0));
        body.addView(label(cx, "Opacity"), full(cx, 4));
        body.addView(opacity, full(cx, 0));

        // HEX on its own line, then red / green / blue / alpha side by side (each box wide enough for 255)
        EditText hexBox = box(cx, "#RRGGBB", 9, false);
        hexBox.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        body.addView(label(cx, "HEX"), full(cx, 12));
        body.addView(hexBox, full(cx, 2));
        EditText[] parts = {box(cx, "R", 3, true), box(cx, "G", 3, true), box(cx, "B", 3, true), box(cx, "A", 3, true)};
        String[] names = {"Red", "Green", "Blue", "Alpha"};
        LinearLayout codes = UiHelper.across(cx);
        for (int k = 0; k < 4; k++) { // a label over each box, so it still reads once a number is in it
            LinearLayout cell = UiHelper.column(cx);
            TextView name = label(cx, names[k]);
            name.setGravity(Gravity.CENTER);
            You.size(name, 12);
            cell.addView(name, new LinearLayout.LayoutParams(-1, -2));
            parts[k].setPadding(You.dp(cx, 4), parts[k].getPaddingTop(), You.dp(cx, 4), parts[k].getPaddingBottom());
            cell.addView(parts[k], new LinearLayout.LayoutParams(-1, -2));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, -2, 1f);
            if (k > 0) lp.setMarginStart(You.dp(cx, 8));
            codes.addView(cell, lp);
        }
        body.addView(codes, full(cx, 8));

        TextView automatic = tab(cx, "Automatic text color");
        LinearLayout.LayoutParams al = new LinearLayout.LayoutParams(-2, You.dp(cx, 36));
        al.topMargin = You.dp(cx, 12);
        body.addView(automatic, al);

        Runnable[] show = new Runnable[1];
        java.util.function.IntConsumer load = c -> { // puts a color into the picker state
            Color.colorToHSV(c, hsv);
            alpha[0] = Color.alpha(c);
        };
        java.util.function.Supplier<Integer> current = () -> (alpha[0] << 24) | (Color.HSVToColor(hsv) & 0xffffff);
        show[0] = () -> {
            int bubble = bubbleHere[0] != null ? bubbleHere[0] : inheritedBubble(cx, kind, thread);
            int text = textHere[0] != null ? textHere[0] : inheritedText(cx, kind, thread, bubbleHere[0]);
            int c = current.get();
            syncing[0] = true;
            wheel.set(hsv[0], hsv[1], hsv[2]);
            bright.setProgress(Math.round(hsv[2] * 100));
            opacity.setProgress(alpha[0]);
            if (!hexBox.hasFocus()) hexBox.setText(hex(c));
            int[] v = {Color.red(c), Color.green(c), Color.blue(c), alpha[0]};
            for (int k = 0; k < 4; k++) if (!parts[k].hasFocus()) parts[k].setText(String.valueOf(v[k]));
            pbg.setColor(bubble);
            preview.setTextColor(text);
            selected(cx, bubbleTab, tab[0] == 0);
            selected(cx, textTab, tab[0] == 1);
            automatic.setVisibility(tab[0] == 1 ? View.VISIBLE : View.GONE);
            selected(cx, automatic, textHere[0] == null);
            syncing[0] = false;
        };
        Runnable changed = () -> { // the picker moved: store it in the tab's color
            if (tab[0] == 0) bubbleHere[0] = current.get();
            else textHere[0] = current.get();
            show[0].run();
        };
        Runnable switchTab = () -> {
            clearFocus(hexBox, parts);
            int bubble = bubbleHere[0] != null ? bubbleHere[0] : inheritedBubble(cx, kind, thread);
            load.accept(tab[0] == 0 ? bubble : textHere[0] != null ? textHere[0] : inheritedText(cx, kind, thread, bubbleHere[0]));
            show[0].run();
        };
        bubbleTab.setOnClickListener(v -> {
            tab[0] = 0;
            switchTab.run();
        });
        textTab.setOnClickListener(v -> {
            tab[0] = 1;
            switchTab.run();
        });
        automatic.setOnClickListener(v -> {
            textHere[0] = null;
            switchTab.run();
        });
        wheel.listener = (h, sat) -> {
            hsv[0] = h;
            hsv[1] = sat;
            if (hsv[2] < .05f) hsv[2] = 1f; // picking a hue on black: bring the brightness up so it shows
            clearFocus(hexBox, parts);
            changed.run();
        };
        bright.setOnSeekBarChangeListener(seek(p -> {
            hsv[2] = p / 100f;
            clearFocus(hexBox, parts);
            changed.run();
        }, syncing));
        opacity.setOnSeekBarChangeListener(seek(p -> {
            alpha[0] = p;
            clearFocus(hexBox, parts);
            changed.run();
        }, syncing));
        hexBox.addTextChangedListener(watch(() -> {
            if (syncing[0]) return;
            Integer c = parseHex(hexBox.getText().toString());
            if (c == null) return;
            load.accept(c);
            changed.run();
        }));
        for (EditText part : parts) part.addTextChangedListener(watch(() -> {
            if (syncing[0]) return;
            int[] v = new int[4];
            for (int k = 0; k < 4; k++) {
                try {
                    v[k] = Integer.parseInt(parts[k].getText().toString().trim());
                } catch (NumberFormatException ex) {
                    return;
                }
                if (v[k] < 0 || v[k] > 255) return;
            }
            Color.colorToHSV(Color.rgb(v[0], v[1], v[2]), hsv);
            alpha[0] = v[3];
            changed.run();
        }));
        switchTab.run();

        String[] buttons = {thread == 0 ? "Default" : "Same as app", "Cancel", "Save"};
        UiHelper.panel(cx, NAMES[kind] + " messages", body, buttons, button -> {
            if (button == 1) return true;
            set(cx, kind, thread, button == 0 ? null : bubbleHere[0]);
            set(cx, TEXT + kind, thread, button == 0 ? null : textHere[0]);
            redraw.run();
            return true;
        });
    }

    /** A pill tab / toggle. */
    private static TextView tab(Context cx, String text) {
        TextView t = UiHelper.text(cx, text, UiHelper.TEXT, false);
        You.size(t, 14);
        t.setTypeface(You.medium());
        t.setGravity(Gravity.CENTER);
        t.setPadding(You.dp(cx, 16), 0, You.dp(cx, 16), 0);
        t.setClickable(true);
        return t;
    }

    /** Paints a pill tab as picked (tonal fill) or not (outline). */
    private static void selected(Context cx, TextView t, boolean on) {
        GradientDrawable d = new GradientDrawable();
        d.setCornerRadius(You.dp(cx, 20));
        if (on) d.setColor(You.SEC_C);
        else d.setStroke(You.dp(cx, 1), You.OUT_V);
        t.setBackground(d);
        t.setTextColor(on ? You.ON_SEC_C : UiHelper.TEXT);
    }

    private static void clearFocus(EditText hexBox, EditText[] parts) {
        hexBox.clearFocus();
        for (EditText p : parts) p.clearFocus();
    }

    private static LinearLayout.LayoutParams full(Context cx, int topDp) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = You.dp(cx, topDp);
        return lp;
    }

    private static TextView label(Context cx, String text) {
        TextView t = UiHelper.text(cx, text, UiHelper.DIM, false);
        You.size(t, 14);
        return t;
    }

    private static SeekBar slider(Context cx, int max) {
        SeekBar s = new SeekBar(cx);
        s.setMax(max);
        s.setProgressTintList(android.content.res.ColorStateList.valueOf(UiHelper.PRIMARY));
        s.setThumbTintList(android.content.res.ColorStateList.valueOf(UiHelper.PRIMARY));
        return s;
    }

    private static EditText box(Context cx, String hint, int max, boolean number) {
        EditText e = UiHelper.field(cx, hint);
        e.setSingleLine(true);
        e.setFilters(new InputFilter[]{new InputFilter.LengthFilter(max)});
        if (number) e.setInputType(InputType.TYPE_CLASS_NUMBER);
        e.setGravity(Gravity.CENTER);
        return e;
    }

    private static SeekBar.OnSeekBarChangeListener seek(java.util.function.IntConsumer moved, boolean[] syncing) {
        return new SeekBar.OnSeekBarChangeListener() {
            @Override
            public void onProgressChanged(SeekBar s, int p, boolean fromUser) {
                if (fromUser && !syncing[0]) moved.accept(p);
            }

            @Override
            public void onStartTrackingTouch(SeekBar s) {
            }

            @Override
            public void onStopTrackingTouch(SeekBar s) {
            }
        };
    }

    private static TextWatcher watch(Runnable changed) {
        return new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int a, int b, int c) {
            }

            @Override
            public void onTextChanged(CharSequence s, int a, int b, int c) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                changed.run();
            }
        };
    }

    /** The hue (around) / saturation (out from the middle) wheel, darkened by the brightness. */
    private static final class Wheel extends View {
        interface Listener {
            void picked(float hue, float saturation);
        }

        Listener listener;
        private float hue, sat, value = 1f;
        private android.graphics.Bitmap disc;
        private final Paint discPaint = new Paint(Paint.ANTI_ALIAS_FLAG | Paint.FILTER_BITMAP_FLAG),
                shadePaint = new Paint(Paint.ANTI_ALIAS_FLAG), thumbPaint = new Paint(Paint.ANTI_ALIAS_FLAG),
                ringPaint = new Paint(Paint.ANTI_ALIAS_FLAG);

        Wheel(Context cx) {
            super(cx);
            ringPaint.setStyle(Paint.Style.STROKE);
            ringPaint.setStrokeWidth(You.dp(cx, 3));
            ringPaint.setColor(0xffffffff);
            setContentDescription("Color wheel");
        }

        void set(float h, float s, float v) {
            hue = h;
            sat = s;
            value = v;
            invalidate();
        }

        /** Draws the hue / saturation disc once per size, pixel by pixel (a sweep gradient shows a seam at red). */
        @Override
        protected void onSizeChanged(int w, int h, int ow, int oh) {
            int d = Math.max(1, Math.round(2 * radius()));
            int[] px = new int[d * d];
            float c = d / 2f;
            float[] hsv = {0, 0, 1};
            for (int y = 0; y < d; y++) {
                for (int x = 0; x < d; x++) {
                    float dx = x + .5f - c, dy = y + .5f - c;
                    float dist = (float) Math.hypot(dx, dy) / c;
                    if (dist > 1.02f) continue;
                    float hue = (float) Math.toDegrees(Math.atan2(-dy, dx));
                    hsv[0] = hue < 0 ? hue + 360 : hue;
                    hsv[1] = Math.min(1f, dist);
                    px[y * d + x] = Color.HSVToColor(hsv);
                }
            }
            disc = android.graphics.Bitmap.createBitmap(px, d, d, android.graphics.Bitmap.Config.ARGB_8888);
            discPaint.setShader(new android.graphics.BitmapShader(disc, Shader.TileMode.CLAMP, Shader.TileMode.CLAMP));
        }

        private float radius() {
            return Math.min(getWidth(), getHeight()) / 2f - You.dp(getContext(), 8);
        }

        @Override
        protected void onDraw(Canvas c) {
            float cx = getWidth() / 2f, cy = getHeight() / 2f, r = Math.min(getWidth(), getHeight()) / 2f - You.dp(getContext(), 8);
            if (disc != null) {
                c.save();
                c.translate(cx - disc.getWidth() / 2f, cy - disc.getHeight() / 2f);
                c.drawCircle(disc.getWidth() / 2f, disc.getHeight() / 2f, r, discPaint); // clean round edge
                c.restore();
            }
            shadePaint.setColor(Color.argb(Math.round((1 - value) * 255), 0, 0, 0));
            c.drawCircle(cx, cy, r, shadePaint);
            // hue 0 at the right, going counterclockwise (matches the sweep above)
            double ang = Math.toRadians(-hue);
            float tx = cx + (float) Math.cos(ang) * sat * r, ty = cy + (float) Math.sin(ang) * sat * r;
            thumbPaint.setColor(Color.HSVToColor(new float[]{hue, sat, value}));
            float tr = You.dp(getContext(), 10);
            c.drawCircle(tx, ty, tr, thumbPaint);
            ringPaint.setColor(value > .5f ? 0xff000000 : 0xffffffff);
            c.drawCircle(tx, ty, tr, ringPaint);
        }

        @Override
        public boolean onTouchEvent(MotionEvent ev) {
            getParent().requestDisallowInterceptTouchEvent(true);
            float cx = getWidth() / 2f, cy = getHeight() / 2f, r = Math.min(getWidth(), getHeight()) / 2f - You.dp(getContext(), 8);
            float dx = ev.getX() - cx, dy = ev.getY() - cy;
            float s = (float) Math.min(1, Math.hypot(dx, dy) / r);
            float h = (float) Math.toDegrees(Math.atan2(-dy, dx));
            if (h < 0) h += 360;
            if (listener != null) listener.picked(h, s);
            return true;
        }
    }
}
