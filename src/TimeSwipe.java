// SPDX-License-Identifier: GPL-2.0-or-later
// Messages (fork): swipe left anywhere in a chat to see every message's time, w/ a lock on end-to-end encrypted ones.
package dev.oddbyte.jivingjibe;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewConfiguration;
import android.view.ViewGroup;

import java.util.function.BooleanSupplier;

/**
 * Swipe-left-to-see-times for the chat list. While the finger drags left, the whole conversation slides left and
 * each message's time (and a lock for an encrypted message) slides in at the right edge, next to its bubble. On
 * release everything springs back. Works from a bubble or from any blank part of the chat.
 *
 * <p>Each message row marks its bubble line w/ a {@link Stamp} under {@link #STAMP_TAG}; the list calls
 * {@link #onTouch} from dispatchTouchEvent and {@link #draw} after drawing its content.
 */
final class TimeSwipe {
    /** View tag key: the {@link Stamp} of a message's bubble line. */
    static final int STAMP_TAG = 0x7f0f0051;

    /** What a message shows when the chat is swiped: its time and whether it was end-to-end encrypted. */
    static final class Stamp {
        final String time;
        final boolean encrypted;

        Stamp(String time, boolean encrypted) {
            this.time = time;
            this.encrypted = encrypted;
        }
    }

    private final Context context;
    private final BooleanSupplier allowed;
    private final int touchSlop, edgeGap, lockSize, lockGap, oneLine;
    private final Paint textPaint = new Paint(Paint.ANTI_ALIAS_FLAG), lockPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private float downX, downY;
    private boolean dragging, scrollingInstead;
    /** How far the conversation is moved left right now, in px. */
    private float shift;
    /** How far it moves before the times are fully in, in px (widest time + lock + gaps). */
    private float reveal;
    private ValueAnimator settle;

    /**
     * @param cx      any context
     * @param allowed tells if a swipe may start now (e.g. not while a message's hold menu is open)
     */
    TimeSwipe(Context cx, BooleanSupplier allowed) {
        context = cx;
        this.allowed = allowed;
        touchSlop = ViewConfiguration.get(cx).getScaledTouchSlop();
        edgeGap = You.dp(cx, 16);
        lockSize = You.dp(cx, 12);
        lockGap = You.dp(cx, 4);
        oneLine = You.dp(cx, 48); // a one-line bubble: 24dp text + 2 x 12dp padding
        textPaint.setTextSize(android.util.TypedValue.applyDimension(android.util.TypedValue.COMPLEX_UNIT_SP, 12,
                cx.getResources().getDisplayMetrics()));
        textPaint.setTypeface(You.medium());
        textPaint.setFontFeatureSettings("tnum");
        textPaint.setTextAlign(Paint.Align.RIGHT);
    }

    /** True while the conversation is moved, so the list must not scroll or pass the touch on. */
    boolean active() {
        return dragging;
    }

    /**
     * Follows a touch on the chat list.
     * @param list    the scrolling list
     * @param content the list's content (it gets moved left)
     * @param ev      the touch event
     * @return true when the swipe took the event (the list must then not see it); the first true for a
     * gesture means the list should get a cancel first
     */
    boolean onTouch(ViewGroup list, View content, MotionEvent ev) {
        int action = ev.getActionMasked();
        if (action == MotionEvent.ACTION_DOWN) {
            downX = ev.getX();
            downY = ev.getY();
            dragging = false;
            scrollingInstead = false;
            if (settle != null && settle.isRunning()) settle.cancel();
            if (shift != 0) moveTo(list, content, 0);
            return false;
        }
        if (action == MotionEvent.ACTION_POINTER_DOWN && !dragging) {
            scrollingInstead = true;
            return false;
        }
        if (action == MotionEvent.ACTION_MOVE) {
            float dx = ev.getX() - downX, dy = ev.getY() - downY;
            if (!dragging) {
                if (scrollingInstead) return false;
                if (Math.abs(dy) > touchSlop && Math.abs(dy) >= Math.abs(dx)) {
                    scrollingInstead = true; // a vertical scroll, leave it to the list
                    return false;
                }
                if (dx > -touchSlop || Math.abs(dx) < 1.5f * Math.abs(dy) || !allowed.getAsBoolean()) return false;
                dragging = true;
                downX += -touchSlop; // start from where the drag was recognized, no jump
                reveal = widestStamp(list, content);
                if (list.getParent() != null) list.getParent().requestDisallowInterceptTouchEvent(true);
                return true;
            }
            float pull = Math.max(0, downX - ev.getX());
            // follows the finger up to the full reveal, then only a little more (a soft stop)
            moveTo(list, content, pull <= reveal ? pull : reveal + (pull - reveal) * .15f);
            return true;
        }
        if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) {
            boolean was = dragging;
            dragging = false;
            if (was) springBack(list, content);
            return was;
        }
        return dragging;
    }

    /** Animates the conversation back into place. */
    private void springBack(ViewGroup list, View content) {
        settle = ValueAnimator.ofFloat(shift, 0);
        settle.setDuration(250);
        settle.setInterpolator(You.DECEL);
        settle.addUpdateListener(a -> moveTo(list, content, (float) a.getAnimatedValue()));
        settle.start();
    }

    private void moveTo(ViewGroup list, View content, float px) {
        shift = px;
        content.setTranslationX(-px);
        list.invalidate();
    }

    /**
     * Draws the times of the messages on screen, sliding in from the right edge w/ the conversation. Called by the
     * list after it drew its content, in its scrolled coordinates.
     */
    void draw(Canvas canvas, ViewGroup list, ViewGroup content) {
        if (shift <= 0) return;
        int top = list.getScrollY(), bottom = top + list.getHeight();
        float right = list.getWidth() - edgeGap + reveal - shift;
        textPaint.setColor(UiHelper.DIM);
        lockPaint.setColor(UiHelper.DIM);
        float alpha = Math.min(1f, shift / Math.max(1f, reveal));
        textPaint.setAlpha(Math.round(255 * alpha));
        lockPaint.setAlpha(Math.round(255 * alpha));
        Paint.FontMetrics fm = textPaint.getFontMetrics();
        for (int k = 0; k < content.getChildCount(); k++) {
            View row = content.getChildAt(k);
            if (row.getVisibility() != View.VISIBLE || !(row instanceof ViewGroup)) continue;
            int rowTop = content.getTop() + row.getTop();
            if (rowTop > bottom || rowTop + row.getHeight() < top) continue;
            ViewGroup rowGroup = (ViewGroup) row;
            for (int n = 0; n < rowGroup.getChildCount(); n++) {
                View line = rowGroup.getChildAt(n);
                Object tag = line.getTag(STAMP_TAG);
                if (!(tag instanceof Stamp)) continue;
                Stamp stamp = (Stamp) tag;
                // next to the bubble's last line: the middle of a one-line bubble, the bottom of a tall one
                float lineBottom = rowTop + row.getTranslationY() + line.getBottom();
                float centerY = lineBottom - Math.min(line.getHeight(), oneLine) / 2f;
                float baseline = centerY - (fm.ascent + fm.descent) / 2f;
                canvas.drawText(stamp.time, right, baseline, textPaint);
                if (stamp.encrypted) drawLock(canvas, right - textPaint.measureText(stamp.time) - lockGap - lockSize,
                        centerY - lockSize / 2f);
            }
        }
    }

    private void drawLock(Canvas canvas, float x, float y) {
        Path lock = Icons.get("lock");
        if (lock == null) return;
        canvas.save();
        canvas.translate(x, y);
        float scale = lockSize / 24f;
        canvas.scale(scale, scale);
        canvas.drawPath(lock, lockPaint);
        canvas.restore();
    }

    /** The widest time (plus its lock) among the messages, so the conversation moves just far enough. */
    private float widestStamp(ViewGroup list, View content) {
        float widest = textPaint.measureText("00:00 AM");
        if (content instanceof ViewGroup) {
            ViewGroup rows = (ViewGroup) content;
            for (int k = 0; k < rows.getChildCount(); k++) {
                View row = rows.getChildAt(k);
                if (!(row instanceof ViewGroup)) continue;
                ViewGroup rowGroup = (ViewGroup) row;
                for (int n = 0; n < rowGroup.getChildCount(); n++) {
                    Object tag = rowGroup.getChildAt(n).getTag(STAMP_TAG);
                    if (!(tag instanceof Stamp)) continue;
                    Stamp stamp = (Stamp) tag;
                    float w = textPaint.measureText(stamp.time) + (stamp.encrypted ? lockSize + lockGap : 0);
                    widest = Math.max(widest, w);
                }
            }
        }
        return widest + You.dp(context, 12); // + the gap between a bubble and its time
    }
}
