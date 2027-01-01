// SPDX-License-Identifier: GPL-2.0-or-later
// Messages (fork): the Verify encryption page (safety code) and the app icon switch.
package dev.oddbyte.jivingjibe;

import android.app.Activity;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Verify encryption (full-screen page) and the launcher icon choice. */
final class VerifyKeys {
    private static final ExecutorService WORK = Executors.newSingleThreadExecutor();

    private VerifyKeys() {
    }

    // ------------------------------------------------------------------ verify encryption

    private static SharedPreferences prefs(Context cx) {
        return cx.getSharedPreferences(Cid.PRF, 0);
    }

    /** The code the user marked as verified for a chat, or null. */
    static String verified(Context cx, long thread) {
        return prefs(cx).getString("verified_code:" + thread, null);
    }

    private static void markVerified(Context cx, long thread, String code) {
        SharedPreferences.Editor ed = prefs(cx).edit();
        if (code == null) ed.remove("verified_code:" + thread);
        else ed.putString("verified_code:" + thread, code);
        ed.apply();
    }

    /**
     * Opens the Verify encryption page for a 1:1 chat.
     * @param ac     the activity
     * @param thread the chat
     * @param name   the other person's name
     * @param code   works out the safety code (blocking; first line = digit groups, an optional second line = a note)
     * @param closed runs when the page closes
     */
    static void open(Activity ac, long thread, String name, Callable<String> code, Runnable closed) {
        Dialog page = new Dialog(ac, android.R.style.Theme_DeviceDefault_NoActionBar);
        page.requestWindowFeature(Window.FEATURE_NO_TITLE);
        Window win = page.getWindow();
        if (win != null) {
            win.setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.MATCH_PARENT);
            win.setBackgroundDrawable(new android.graphics.drawable.ColorDrawable(UiHelper.DEEP));
            win.setStatusBarColor(UiHelper.DEEP);
            win.setNavigationBarColor(UiHelper.DEEP);
            win.getDecorView().setSystemUiVisibility(You.dark(ac) ? 0
                    : View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
        }

        LinearLayout root = UiHelper.column(ac);
        root.setBackgroundColor(UiHelper.DEEP);
        // keep clear of the status and navigation bars (the page draws under them)
        root.setOnApplyWindowInsetsListener((v, in) -> {
            android.graphics.Insets bars = in.getInsets(android.view.WindowInsets.Type.systemBars());
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return in;
        });
        root.addView(UiHelper.bar(ac, page::dismiss, "Back", null, "Verify encryption"), new LinearLayout.LayoutParams(-1, -2));

        LinearLayout body = UiHelper.column(ac);
        body.setPadding(You.dp(ac, 24), You.dp(ac, 8), You.dp(ac, 24), You.dp(ac, 24));
        body.setGravity(Gravity.CENTER_HORIZONTAL);
        ScrollView scroll = new ScrollView(ac);
        scroll.addView(body);
        root.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1f));

        View shield = UiHelper.glyphView(ac, "shield", UiHelper.PRIMARY, 1);
        LinearLayout.LayoutParams sp = new LinearLayout.LayoutParams(You.dp(ac, 40), You.dp(ac, 40));
        sp.topMargin = You.dp(ac, 8);
        body.addView(shield, sp);

        TextView intro = text(ac, "Compare this code with the one on " + name + "'s phone. If the numbers match, "
                + "your messages are end-to-end encrypted with them and no one is in between.", UiHelper.DIM, 14);
        intro.setGravity(Gravity.CENTER);
        body.addView(intro, margins(ac, 16));

        LinearLayout card = UiHelper.column(ac);
        card.setGravity(Gravity.CENTER_HORIZONTAL);
        card.setBackground(You.round(ac, You.SURF_HIGH, 24));
        card.setPadding(You.dp(ac, 16), You.dp(ac, 20), You.dp(ac, 16), You.dp(ac, 20));
        LinearLayout.LayoutParams cardParams = new LinearLayout.LayoutParams(-1, -2);
        cardParams.topMargin = You.dp(ac, 24);
        View loading = UiHelper.loader(ac, 5, UiHelper.TEXT, UiHelper.DIVIDER);
        card.addView(loading);
        body.addView(card, cardParams);

        TextView status = text(ac, "", UiHelper.DIM, 14);
        status.setGravity(Gravity.CENTER);
        body.addView(status, margins(ac, 16));

        TextView how = text(ac, "On their phone: in Google Messages, open the chat, tap the contact name, then "
                + "Verify encryption. In Messages: open the chat menu, then Verify encryption.", UiHelper.DIM, 14);
        how.setGravity(Gravity.CENTER);
        body.addView(how, margins(ac, 16));

        LinearLayout buttons = UiHelper.column(ac);
        buttons.setVisibility(View.GONE);
        body.addView(buttons, margins(ac, 24));

        page.setContentView(root);
        page.setOnDismissListener(d -> closed.run()); // e.g. Details redraws "Keys verified"
        page.show();

        WORK.execute(() -> {
            String found = null, error = null;
            try {
                found = code.call();
            } catch (Exception ex) {
                error = String.valueOf(ex.getMessage());
            }
            String foundCode = found, foundError = error;
            ac.runOnUiThread(() -> {
                if (!page.isShowing()) return;
                card.removeView(loading);
                if (foundError != null || foundCode == null) {
                    // short words on screen; the technical reason stays in the log
                    RcsClient.p("verify: thread " + thread + " has no safety code: " + foundError);
                    TextView none = text(ac, "No code yet. Encryption with " + name + " isn't set up.", UiHelper.TEXT, 16);
                    none.setGravity(Gravity.CENTER);
                    card.addView(none, new LinearLayout.LayoutParams(-1, -2));
                    return;
                }
                String[] lines = foundCode.split("\n", 2);
                String digits = lines[0].trim();
                String[] groups = digits.split("\\s+");
                for (int row = 0; row * 4 < groups.length; row++) {
                    StringBuilder sb = new StringBuilder();
                    for (int col = 0; col < 4 && row * 4 + col < groups.length; col++) {
                        if (col > 0) sb.append("   ");
                        sb.append(groups[row * 4 + col]);
                    }
                    TextView rowView = text(ac, sb.toString(), UiHelper.TEXT, 20);
                    rowView.setTypeface(android.graphics.Typeface.MONOSPACE);
                    rowView.setMaxLines(1);
                    rowView.setGravity(Gravity.CENTER);
                    // full width + centered text, and the digits shrink (down to 12 sp) instead of being cut off
                    rowView.setAutoSizeTextTypeUniformWithConfiguration(12, 20, 1, android.util.TypedValue.COMPLEX_UNIT_SP);
                    LinearLayout.LayoutParams rp = new LinearLayout.LayoutParams(-1, You.dp(ac, 32));
                    if (row > 0) rp.topMargin = You.dp(ac, 6);
                    card.addView(rowView, rp);
                }
                if (lines.length > 1 && !lines[1].trim().isEmpty()) {
                    TextView note = text(ac, lines[1].trim(), UiHelper.WARNING, 14);
                    note.setGravity(Gravity.CENTER);
                    card.addView(note, margins(ac, 12));
                }
                Runnable[] redraw = new Runnable[1];
                redraw[0] = () -> {
                    String mine = verified(ac, thread);
                    boolean ok = digits.equals(mine);
                    status.setText(ok ? "\u2713  You marked this code as verified"
                            : mine != null ? "The code changed since you verified it. Compare it again."
                            : "Not verified yet");
                    status.setTextColor(ok ? UiHelper.SUCCESS : mine != null ? UiHelper.ERROR : UiHelper.DIM);
                    buttons.removeAllViews();
                    buttons.addView(UiHelper.button(ac, ok ? "Mark as not verified" : "Mark as verified", ok ? null : "shield", UiHelper.PRIMARY, UiHelper.PRIMARY, () -> {
                        markVerified(ac, thread, ok ? null : digits);
                        redraw[0].run();
                    }), new LinearLayout.LayoutParams(-1, -2));
                    LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
                    lp.topMargin = You.dp(ac, 8);
                    buttons.addView(UiHelper.button(ac, "Copy code", null, You.SEC_C, You.SEC_C, () -> {
                        ac.getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText("Safety code", digits));
                    }), lp);
                    LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(-1, -2);
                    lp2.topMargin = You.dp(ac, 8);
                    buttons.addView(UiHelper.button(ac, "Share code", null, You.SEC_C, You.SEC_C, () -> ac.startActivity(Intent.createChooser(
                            new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, digits),
                            "Share code"))), lp2);
                };
                redraw[0].run();
                buttons.setVisibility(View.VISIBLE);
            });
        });
    }

    private static TextView text(Context cx, String s, int color, float sp) {
        TextView t = UiHelper.text(cx, s, color, false);
        You.size(t, sp);
        return t;
    }

    private static LinearLayout.LayoutParams margins(Context cx, int topDp) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2); // full width, text centered in it
        lp.topMargin = You.dp(cx, topDp);
        return lp;
    }

    // ------------------------------------------------------------------ app icon

    /** The launcher entries (activity-aliases in the manifest), one per icon. */
    static final String ICON_COLOR = "dev.oddbyte.jivingjibe.IconColor", ICON_BLACK_WHITE = "dev.oddbyte.jivingjibe.IconBlackWhite";

    /** 0 = color, 1 = black and white. */
    static int icon(Context cx) {
        int st = cx.getPackageManager().getComponentEnabledSetting(new ComponentName(cx.getPackageName(), ICON_BLACK_WHITE));
        return st == PackageManager.COMPONENT_ENABLED_STATE_ENABLED ? 1 : 0;
    }

    /**
     * Switches the launcher icon. Android closes the app when the entry it was opened from is turned off; the next
     * launch uses the new icon.
     */
    static void icon(Context cx, int which) {
        PackageManager pm = cx.getPackageManager();
        ComponentName on = new ComponentName(cx.getPackageName(), which == 1 ? ICON_BLACK_WHITE : ICON_COLOR);
        ComponentName off = new ComponentName(cx.getPackageName(), which == 1 ? ICON_COLOR : ICON_BLACK_WHITE);
        if (pm.getComponentEnabledSetting(on) == PackageManager.COMPONENT_ENABLED_STATE_ENABLED) return;
        pm.setComponentEnabledSetting(on, PackageManager.COMPONENT_ENABLED_STATE_ENABLED, PackageManager.DONT_KILL_APP);
        pm.setComponentEnabledSetting(off, PackageManager.COMPONENT_ENABLED_STATE_DISABLED, PackageManager.DONT_KILL_APP);
    }
}
