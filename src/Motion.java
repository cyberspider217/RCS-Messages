// SPDX-License-Identifier: GPL-2.0-or-later
// Messages (fork): small motions for the Material You look (chat list, menus, snackbars, chat details).
package dev.oddbyte.jivingjibe;

import android.animation.Animator;
import android.animation.AnimatorListenerAdapter;
import android.animation.TimeInterpolator;
import android.animation.ValueAnimator;
import android.app.Activity;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Path;
import android.graphics.drawable.BitmapDrawable;
import android.os.SystemClock;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewTreeObserver;
import android.view.animation.OvershootInterpolator;
import android.view.animation.PathInterpolator;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.HashMap;
import java.util.Map;

/**
 * Every motion here is skipped when the Material You look is off, or when the phone has animations turned off
 * (Settings > Accessibility > Remove animations), so nothing waits on an animation that never runs.
 */
final class Motion {
    /** Material 3 "emphasized": quick start, long soft landing. For things that move across the screen. */
    static final TimeInterpolator EMPHASIZED;
    /** Material 3 "emphasized decelerate": for things that come in. */
    static final TimeInterpolator ENTER = new PathInterpolator(.05f, .7f, .1f, 1f);
    /** Material 3 "emphasized accelerate": for things that leave. */
    static final TimeInterpolator LEAVE = new PathInterpolator(.3f, 0f, .8f, .15f);
    /** Material 3 "standard": for things that change in place. */
    static final TimeInterpolator STANDARD = new PathInterpolator(.2f, 0f, 0f, 1f);

    /** View tags that mark parts of a message row, so an update can find them in the new row. */
    static final int BUBBLE_TAG = 0x7f0f0041, META_TAG = 0x7f0f0042, REACTION_TAG = 0x7f0f0043;

    static {
        Path path = new Path();
        path.moveTo(0, 0);
        path.cubicTo(.05f, 0, .133333f, .06f, .166666f, .4f);
        path.cubicTo(.208333f, .82f, .25f, 1f, 1f, 1f);
        EMPHASIZED = new PathInterpolator(path);
    }

    private Motion() {
    }

    /** True when motions should run: Material You look on and the phone's animations on. */
    static boolean on() {
        return You.on && ValueAnimator.areAnimatorsEnabled();
    }

    private static int dp(View view, float value) {
        return You.dp(view.getContext(), value);
    }

    // ------------------------------------------------------------------ chat list

    /**
     * A swiped chat that goes away (archive, delete): it keeps sliding off the screen, then the gap closes,
     * then the action runs.
     * @param wrapper the swipe wrapper (its height closes)
     * @param row     the row that slides
     * @param right   true when it was swiped to the right
     * @param action  what the swipe does
     */
    static void swipeAway(View wrapper, View row, boolean right, Runnable action) {
        if (!on()) {
            row.setTranslationX(0);
            action.run();
            return;
        }
        float end = right ? wrapper.getWidth() : -wrapper.getWidth();
        row.animate().translationX(end).setDuration(160).setInterpolator(LEAVE).withEndAction(() -> {
            int startHeight = wrapper.getHeight();
            ValueAnimator close = ValueAnimator.ofInt(startHeight, 0);
            close.setDuration(200);
            close.setInterpolator(STANDARD);
            close.addUpdateListener(a -> {
                ViewGroup.LayoutParams lp = wrapper.getLayoutParams();
                lp.height = (Integer) a.getAnimatedValue();
                wrapper.setLayoutParams(lp);
            });
            close.addListener(new AnimatorListenerAdapter() {
                @Override
                public void onAnimationEnd(Animator animation) {
                    action.run();
                }
            });
            close.start();
        }).start();
    }

    /**
     * Puts a swiped-away row back the way it was, for when the same row view shows again (Undo, unarchive).
     * @param wrapper the swipe wrapper
     * @param row     the row in it
     */
    static void swipeReset(View wrapper, View row) {
        row.animate().cancel();
        row.setTranslationX(0);
        ViewGroup.LayoutParams lp = wrapper.getLayoutParams();
        if (lp != null && lp.height != ViewGroup.LayoutParams.WRAP_CONTENT) {
            lp.height = ViewGroup.LayoutParams.WRAP_CONTENT;
            wrapper.setLayoutParams(lp);
        }
    }

    /** Where each chat row was before the list was rebuilt, and which view showed it. */
    static final class ListPlaces {
        final Map<Long, Integer> tops = new HashMap<>();
        final Map<Long, View> views = new HashMap<>();
    }

    /**
     * Notes where every chat row sits, before the list is rebuilt.
     * @param list the chat list column
     * @return the places (empty when the list isn't on screen)
     */
    static ListPlaces rememberList(ViewGroup list) {
        ListPlaces places = new ListPlaces();
        if (!on() || !list.isAttachedToWindow()) return places;
        for (int k = 0; k < list.getChildCount(); k++) {
            View row = list.getChildAt(k);
            Long thread = threadOf(row);
            if (thread == null || row.getVisibility() != View.VISIBLE) continue;
            places.tops.put(thread, row.getTop());
            places.views.put(thread, row);
        }
        return places;
    }

    /**
     * After a rebuild: rows that moved slide from where they were, rows that changed (read, selected, typing)
     * fade into their new look, and new rows fade in.
     * @param list   the chat list column
     * @param before where the rows were
     */
    static void animateList(ViewGroup list, ListPlaces before) {
        if (!on() || before.tops.isEmpty()) return;
        afterLayout(list, () -> {
            for (int k = 0; k < list.getChildCount(); k++) {
                View row = list.getChildAt(k);
                Long thread = threadOf(row);
                if (thread == null || row.getVisibility() != View.VISIBLE) continue;
                Integer oldTop = before.tops.get(thread);
                if (oldTop == null) {
                    row.setAlpha(0f);
                    row.animate().alpha(1f).setDuration(200).setInterpolator(STANDARD).start();
                    continue;
                }
                int moved = oldTop - row.getTop();
                if (moved != 0) {
                    row.setTranslationY(moved);
                    row.animate().translationY(0f).setDuration(350).setInterpolator(EMPHASIZED).start();
                }
                if (before.views.get(thread) != row) {
                    row.setAlpha(.4f);
                    row.animate().alpha(1f).setDuration(180).setInterpolator(STANDARD).start();
                }
            }
        });
    }

    private static Long threadOf(View row) {
        Object tag = row.getTag();
        if (!(tag instanceof Object[]) || ((Object[]) tag).length < 3 || !(((Object[]) tag)[2] instanceof Long)) return null;
        return (Long) ((Object[]) tag)[2];
    }

    /**
     * A small pop: grows from 60% while fading in. For the avatar that turns into a check mark and back.
     * @param view the view
     */
    static void pop(View view) {
        if (!on()) return;
        view.setScaleX(.6f);
        view.setScaleY(.6f);
        view.setAlpha(0f);
        view.animate().scaleX(1f).scaleY(1f).alpha(1f).setDuration(200).setInterpolator(ENTER).start();
    }

    /**
     * Fades a view in (a new top bar, a list after a folder change).
     * @param view the view
     * @param ms   how long, in milliseconds
     */
    static void fadeIn(View view, long ms) {
        if (!on() || view == null) return;
        view.setAlpha(0f);
        view.animate().alpha(1f).setDuration(ms).setInterpolator(STANDARD).start();
    }

    /**
     * Shows or hides a floating button by growing / shrinking it, instead of popping.
     * @param button the button
     * @param show   true to show
     */
    static void showButton(View button, boolean show) {
        if (button == null) return;
        boolean shown = button.getVisibility() == View.VISIBLE;
        if (!on() || !button.isAttachedToWindow()) {
            button.animate().cancel();
            button.setVisibility(show ? View.VISIBLE : View.GONE);
            button.setScaleX(1f);
            button.setScaleY(1f);
            button.setAlpha(1f);
            return;
        }
        if (show == shown && button.getTag(BUTTON_LEAVING) == null) return;
        button.animate().cancel();
        if (show) {
            button.setTag(BUTTON_LEAVING, null);
            if (!shown) {
                button.setScaleX(.4f);
                button.setScaleY(.4f);
                button.setAlpha(0f);
                button.setVisibility(View.VISIBLE);
            }
            button.animate().scaleX(1f).scaleY(1f).alpha(1f).setDuration(200).setInterpolator(ENTER).start();
        } else {
            button.setTag(BUTTON_LEAVING, Boolean.TRUE);
            button.animate().scaleX(.4f).scaleY(.4f).alpha(0f).setDuration(150).setInterpolator(LEAVE)
                    .withEndAction(() -> {
                        button.setTag(BUTTON_LEAVING, null);
                        button.setVisibility(View.GONE);
                        button.setScaleX(1f);
                        button.setScaleY(1f);
                        button.setAlpha(1f);
                    }).start();
        }
    }

    private static final int BUTTON_LEAVING = 0x7f0f0044;

    /**
     * Makes the Start chat button shrink to its icon while the list scrolls down, and grow back when it
     * scrolls up, like Material's extended button.
     * @param button the extended button (icon + label)
     * @param list   the scrolling list
     */
    static void shrinkOnScroll(TextView button, ScrollView list) {
        if (!You.on) return;
        button.setSingleLine(true);
        boolean[] small = {false};
        int[] wide = {0};
        int textColor = button.getCurrentTextColor();
        list.setOnScrollChangeListener((v, x, y, oldX, oldY) -> {
            if (!on() || button.getVisibility() != View.VISIBLE) return;
            int slop = dp(button, 4);
            boolean down = y > oldY + slop, up = y < oldY - slop;
            if (down && !small[0] && y > dp(button, 24)) {
                small[0] = true;
                wide[0] = button.getWidth();
                resize(button, wide[0], dp(button, 56), textColor, 255, 0);
            } else if ((up || y == 0) && small[0]) {
                small[0] = false;
                resize(button, button.getWidth(), wide[0], textColor, 0, 255);
            }
        });
    }

    private static void resize(TextView button, int from, int to, int color, int alphaFrom, int alphaTo) {
        ValueAnimator run = ValueAnimator.ofFloat(0f, 1f);
        run.setDuration(250);
        run.setInterpolator(EMPHASIZED);
        run.addUpdateListener(a -> {
            float f = (Float) a.getAnimatedValue();
            ViewGroup.LayoutParams lp = button.getLayoutParams();
            lp.width = Math.round(from + (to - from) * f);
            button.setLayoutParams(lp);
            int alpha = Math.round(alphaFrom + (alphaTo - alphaFrom) * Math.min(1f, f * 1.5f));
            button.setTextColor((color & 0x00ffffff) | (alpha * (color >>> 24) / 255) << 24);
        });
        run.addListener(new AnimatorListenerAdapter() {
            @Override
            public void onAnimationEnd(Animator animation) {
                if (alphaTo == 255) {
                    // back to its own width, so a label change still fits
                    ViewGroup.LayoutParams lp = button.getLayoutParams();
                    lp.width = ViewGroup.LayoutParams.WRAP_CONTENT;
                    button.setLayoutParams(lp);
                }
            }
        });
        run.start();
    }

    // ------------------------------------------------------------------ menus and snackbars

    /**
     * Opens a menu: fades in while growing from the corner nearest to what opened it.
     * @param menu  the menu
     * @param right true when it hangs from the right side
     * @param below true when it opens downward
     */
    static void menuIn(View menu, boolean right, boolean below) {
        if (!on()) return;
        menu.setAlpha(0f);
        menu.setScaleX(.85f);
        menu.setScaleY(.7f);
        afterLayout(menu, () -> {
            menu.setPivotX(right ? menu.getWidth() : 0);
            menu.setPivotY(below ? 0 : menu.getHeight());
            menu.animate().alpha(1f).scaleX(1f).scaleY(1f).setDuration(200).setInterpolator(ENTER).start();
        });
    }

    /**
     * Closes a menu layer with a quick fade, then removes it.
     * @param layer the layer (menu + the touch catcher behind it)
     */
    static void menuOut(View layer) {
        if (!(layer.getParent() instanceof ViewGroup)) return;
        ViewGroup parent = (ViewGroup) layer.getParent();
        if (!on()) {
            parent.removeView(layer);
            return;
        }
        layer.setEnabled(false);
        layer.animate().alpha(0f).setDuration(100).setInterpolator(STANDARD)
                .withEndAction(() -> parent.removeView(layer)).start();
    }

    /**
     * A snackbar comes in: fades in while rising a little from the bottom.
     * @param bar the snackbar
     */
    static void snackIn(View bar) {
        if (!on()) return;
        bar.setAlpha(0f);
        bar.setTranslationY(dp(bar, 24));
        bar.animate().alpha(1f).translationY(0f).setDuration(250).setInterpolator(ENTER).start();
    }

    /**
     * A snackbar leaves: fades out and sinks a little, then is removed.
     * @param host the snackbar's frame
     * @param bar  the snackbar
     */
    static void snackOut(ViewGroup host, View bar) {
        if (!on() || bar.getParent() != host) {
            host.removeView(bar);
            return;
        }
        bar.animate().alpha(0f).translationY(dp(bar, 12)).setDuration(150).setInterpolator(LEAVE)
                .withEndAction(() -> host.removeView(bar)).start();
    }

    // ------------------------------------------------------------------ inside a chat

    /**
     * A message that changed after it was shown: a sent message comes up to full strength, a new status line
     * (Delivered, Read) fades in, a new reaction pops.
     * @param row             the new row
     * @param wasSending      true when it showed as sending before
     * @param sending         true when it still shows as sending
     * @param statusChanged   true when its status line changed
     * @param reactionChanged true when its reactions changed and it still has some
     */
    static void messageChanged(View row, boolean wasSending, boolean sending, boolean statusChanged,
                               boolean reactionChanged) {
        if (!on()) return;
        View bubble = findTagged(row, BUBBLE_TAG);
        if (wasSending && !sending && bubble != null) {
            bubble.setAlpha(.6f);
            bubble.animate().alpha(1f).setDuration(250).setInterpolator(STANDARD).start();
        }
        View meta = findTagged(row, META_TAG);
        if (statusChanged && meta != null) {
            meta.setAlpha(0f);
            meta.animate().alpha(1f).setDuration(200).setInterpolator(STANDARD).start();
        }
        View chip = findTagged(row, REACTION_TAG);
        if (reactionChanged && chip != null) {
            chip.setScaleX(0f);
            chip.setScaleY(0f);
            chip.animate().scaleX(1f).scaleY(1f).setDuration(300).setInterpolator(new OvershootInterpolator(2.5f)).start();
        }
    }

    /** Finds the first view under {@code root} that carries {@code key} as a keyed tag. */
    static View findTagged(View root, int key) {
        if (root.getTag(key) != null) return root;
        if (!(root instanceof ViewGroup)) return null;
        ViewGroup group = (ViewGroup) root;
        for (int k = 0; k < group.getChildCount(); k++) {
            View found = findTagged(group.getChildAt(k), key);
            if (found != null) return found;
        }
        return null;
    }

    /**
     * A picture that finished loading after its row was already on screen fades in, instead of popping.
     * @param view the picture
     */
    static void mediaLoaded(View view) {
        if (!on()) return;
        view.setAlpha(0f);
        view.animate().alpha(1f).setDuration(220).setInterpolator(STANDARD).start();
    }

    // ------------------------------------------------------------------ theme change

    private static Bitmap themeSnapshot;
    private static long themeSnapshotAt;

    /**
     * Takes a picture of the screen before the app redraws itself in a new theme, so the new look can fade in
     * over it instead of flashing.
     * @param activity the activity about to redraw
     */
    static void beforeThemeChange(Activity activity) {
        if (!ValueAnimator.areAnimatorsEnabled()) return;
        View decor = activity.getWindow().getDecorView();
        if (decor.getWidth() == 0 || decor.getHeight() == 0) return;
        try {
            Bitmap shot = Bitmap.createBitmap(decor.getWidth(), decor.getHeight(), Bitmap.Config.ARGB_8888);
            decor.draw(new Canvas(shot));
            themeSnapshot = shot;
            themeSnapshotAt = SystemClock.uptimeMillis();
        } catch (RuntimeException | OutOfMemoryError e) {
            themeSnapshot = null;
        }
    }

    /**
     * After the redraw: lays the old picture over the new screen and fades it away.
     * @param activity the new activity
     */
    static void afterThemeChange(Activity activity) {
        Bitmap shot = themeSnapshot;
        themeSnapshot = null;
        if (shot == null || SystemClock.uptimeMillis() - themeSnapshotAt > 3000) return;
        View decor = activity.getWindow().getDecorView();
        BitmapDrawable picture = new BitmapDrawable(activity.getResources(), shot);
        picture.setBounds(0, 0, shot.getWidth(), shot.getHeight());
        decor.getOverlay().add(picture);
        ValueAnimator fade = ValueAnimator.ofInt(255, 0);
        fade.setStartDelay(60);
        fade.setDuration(300);
        fade.setInterpolator(STANDARD);
        fade.addUpdateListener(a -> {
            picture.setAlpha((Integer) a.getAnimatedValue());
            decor.invalidate();
        });
        fade.addListener(new AnimatorListenerAdapter() {
            @Override
            public void onAnimationEnd(Animator animation) {
                decor.getOverlay().remove(picture);
            }
        });
        fade.start();
    }

    // ------------------------------------------------------------------ settings pages

    /** Where the rows of a settings page were, and how far it was scrolled. */
    static final class PagePlaces {
        final Map<String, Integer> tops = new HashMap<>();
        int scroll = -1;
    }

    /**
     * Notes the rows of a settings page before it is drawn again (a switch that shows or hides other rows).
     * @param root the old page
     * @return the places
     */
    static PagePlaces rememberPage(View root) {
        PagePlaces places = new PagePlaces();
        if (!on() || root == null || !root.isAttachedToWindow()) return places;
        ScrollView scroll = firstScroll(root);
        if (scroll != null) places.scroll = scroll.getScrollY();
        int[] at = new int[2];
        for (Map.Entry<String, View> row : rows(root).entrySet()) {
            row.getValue().getLocationInWindow(at);
            places.tops.put(row.getKey(), at[1]);
        }
        return places;
    }

    /**
     * Draws the page change: keeps the scroll where it was, rows that moved slide to their new place, and
     * new rows fade in.
     * @param root   the new page
     * @param before the old places
     */
    static void animatePage(View root, PagePlaces before) {
        if (!on() || before.tops.isEmpty()) return;
        ScrollView scroll = firstScroll(root);
        // all in the first frame of the new page: scroll back to where it was, then put every row where it was
        // and let it slide, so no frame shows the page in a different place
        afterLayout(root, () -> {
            if (scroll != null && before.scroll > 0) scroll.scrollTo(0, before.scroll);
            int[] at = new int[2];
            for (Map.Entry<String, View> entry : rows(root).entrySet()) {
                View row = entry.getValue();
                Integer oldTop = before.tops.get(entry.getKey());
                if (oldTop == null) {
                    row.setAlpha(0f);
                    row.setTranslationY(-dp(row, 8));
                    row.animate().alpha(1f).translationY(0f).setStartDelay(60).setDuration(220)
                            .setInterpolator(ENTER).start();
                    continue;
                }
                row.getLocationInWindow(at);
                int moved = oldTop - at[1];
                if (moved != 0 && Math.abs(moved) < root.getHeight()) {
                    row.setTranslationY(moved);
                    row.animate().translationY(0f).setDuration(300).setInterpolator(EMPHASIZED).start();
                }
            }
        });
    }

    /**
     * Finds the rows of a page: each view with its own background that holds text (a row card), and each
     * text that stands alone (a heading, a note). The key is the row's first text, numbered when it repeats.
     */
    private static Map<String, View> rows(View root) {
        Map<String, View> found = new java.util.LinkedHashMap<>();
        collect(root, found, root, false);
        return found;
    }

    private static void collect(View view, Map<String, View> found, View root, boolean insideRow) {
        if (view.getVisibility() != View.VISIBLE) return;
        boolean isRow = !insideRow && view != root && view.getBackground() != null && view.getHeight() > 0
                && view.getHeight() < dp(view, 160) && firstText(view) != null;
        if (isRow || !insideRow && view instanceof TextView && !(view instanceof android.widget.EditText)
                && view.getParent() != null && ((View) view.getParent()).getBackground() == null) {
            String text = firstText(view);
            if (text != null && !text.isEmpty()) {
                String key = text;
                for (int n = 2; found.containsKey(key); n++) key = text + "#" + n;
                found.put(key, view);
            }
            if (isRow) return;
        }
        if (view instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) view;
            for (int k = 0; k < group.getChildCount(); k++) collect(group.getChildAt(k), found, root, insideRow);
        }
    }

    private static String firstText(View view) {
        if (view instanceof TextView) {
            CharSequence text = ((TextView) view).getText();
            return text == null || text.length() == 0 ? null : text.toString();
        }
        if (!(view instanceof ViewGroup)) return null;
        ViewGroup group = (ViewGroup) view;
        for (int k = 0; k < group.getChildCount(); k++) {
            String text = firstText(group.getChildAt(k));
            if (text != null) return text;
        }
        return null;
    }

    private static ScrollView firstScroll(View view) {
        if (view instanceof ScrollView) return (ScrollView) view;
        if (!(view instanceof ViewGroup)) return null;
        ViewGroup group = (ViewGroup) view;
        for (int k = 0; k < group.getChildCount(); k++) {
            ScrollView found = firstScroll(group.getChildAt(k));
            if (found != null) return found;
        }
        return null;
    }

    // ------------------------------------------------------------------ helpers

    /**
     * Runs once the view has been measured and placed, just before the next frame is drawn.
     * @param view the view
     * @param then what to run
     */
    static void afterLayout(View view, Runnable then) {
        ViewTreeObserver observer = view.getViewTreeObserver();
        observer.addOnPreDrawListener(new ViewTreeObserver.OnPreDrawListener() {
            @Override
            public boolean onPreDraw() {
                ViewTreeObserver live = view.getViewTreeObserver();
                if (live.isAlive()) live.removeOnPreDrawListener(this);
                then.run();
                return true;
            }
        });
    }
}
