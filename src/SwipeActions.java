// SPDX-License-Identifier: GPL-2.0-or-later
// Messages (fork): what swiping a chat left or right does in the chat list (Settings > Chats > Swipe actions).
package dev.oddbyte.jivingjibe;

import android.content.Context;
import android.content.SharedPreferences;
import android.view.View;
import android.widget.TextView;

/**
 * The swipe actions a person can pick for each direction, and where the choice is stored.
 * Swiping right used to archive and swiping left used to delete, so those stay the defaults.
 */
final class SwipeActions {
    static final String NONE = "none";
    static final String ARCHIVE = "archive";
    static final String DELETE = "delete";
    static final String READ = "read";
    static final String PIN = "pin";
    static final String MUTE = "mute";

    /** The actions in the order the settings list shows them. */
    static final String[] ACTIONS = {ARCHIVE, DELETE, READ, PIN, MUTE, NONE};
    /** The names the settings list shows, in the same order as {@link #ACTIONS}. */
    static final String[] ACTION_NAMES = {"Archive", "Delete", "Mark as read / unread", "Pin / unpin",
            "Mute / unmute", "None"};

    private static final String RIGHT_KEY = "swipe_right";
    private static final String LEFT_KEY = "swipe_left";

    private SwipeActions() {
    }

    /**
     * Reads what swiping right does.
     * @param context any context
     * @return one of the actions
     */
    static String right(Context context) {
        return read(context, RIGHT_KEY, ARCHIVE);
    }

    /**
     * Reads what swiping left does.
     * @param context any context
     * @return one of the actions
     */
    static String left(Context context) {
        return read(context, LEFT_KEY, DELETE);
    }

    /**
     * Stores what swiping right or left does.
     * @param context any context
     * @param right   true for the right swipe, false for the left swipe
     * @param index   the picked position in {@link #ACTIONS}
     */
    static void save(Context context, boolean right, int index) {
        prefs(context).edit().putString(right ? RIGHT_KEY : LEFT_KEY, ACTIONS[index]).apply();
    }

    /**
     * Finds the settings list position of an action.
     * @param action the action
     * @return its position in {@link #ACTIONS}
     */
    static int indexOf(String action) {
        for (int k = 0; k < ACTIONS.length; k++) if (ACTIONS[k].equals(action)) return k;
        return 0;
    }

    /**
     * Tells if an action takes the chat out of the list (so the row slides away and the gap closes).
     * @param action the action
     * @return true for archive / unarchive and delete
     */
    static boolean removesChat(String action) {
        return ARCHIVE.equals(action) || DELETE.equals(action);
    }

    /**
     * Words the label that shows behind a chat while it's swiped.
     * @param action   the action
     * @param archived true when the chat is archived
     * @param unread   true when the chat has unread messages
     * @param pinned   true when the chat is pinned
     * @param muted    true when the chat is muted
     * @return the label
     */
    static String label(String action, boolean archived, boolean unread, boolean pinned, boolean muted) {
        switch (action) {
            case ARCHIVE:
                return archived ? "Unarchive" : "Archive";
            case DELETE:
                return "Delete";
            case READ:
                return unread ? "Mark as read" : "Mark as unread";
            case PIN:
                return pinned ? "Unpin" : "Pin";
            case MUTE:
                return muted ? "Unmute" : "Mute";
            default:
                return "";
        }
    }

    /**
     * Colors the two labels behind a swiped chat by what they do: delete in the error color, read / unread
     * in the primary container color, the others in the secondary container color.
     * @param swipe       the swipe wrapper (its first two children are the right and left labels)
     * @param rightAction what swiping right does
     * @param leftAction  what swiping left does
     */
    static void colorLabels(View swipe, String rightAction, String leftAction) {
        if (!You.on || !(swipe instanceof UiHelper.Swipe)) return;
        UiHelper.Swipe wrapper = (UiHelper.Swipe) swipe;
        colorLabel((TextView) wrapper.getChildAt(0), rightAction);
        colorLabel((TextView) wrapper.getChildAt(1), leftAction);
    }

    private static void colorLabel(TextView label, String action) {
        Context context = label.getContext();
        boolean dark = You.dark(context);
        int background, text;
        if (DELETE.equals(action)) {
            background = dark ? 0xff93000a : 0xffffdad6;
            text = dark ? 0xffffdad6 : 0xff410002;
        } else if (READ.equals(action)) {
            background = You.PRI_C;
            text = You.ON_PRI_C;
        } else {
            background = You.SEC_C;
            text = You.ON_SEC_C;
        }
        label.setBackground(You.round(context, background, 100));
        label.setTextColor(text);
    }

    private static String read(Context context, String key, String fallback) {
        String action = prefs(context).getString(key, fallback);
        for (String known : ACTIONS) if (known.equals(action)) return action;
        return fallback;
    }

    private static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences(Cid.PRF, 0);
    }
}
