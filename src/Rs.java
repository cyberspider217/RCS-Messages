// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Parsed SIP response.
 */
final class Rs {
    int code;
    String why = "";
    final LinkedHashMap<String, List<String>> h = new LinkedHashMap<>();
    String body = "";

    /**
     * Makes an empty response.
     */
    Rs() {
    }

    /**
     * Gets the first value of a header.
     * @param str the header name, any case
     * @return the value / null when the header is missing
     */
    String hd(String str) {
        List<String> list = this.h.get(str.toLowerCase(Locale.US));
        if (list == null || list.isEmpty()) {
            return null;
        }
        return list.get(0);
    }

    /**
     * Gets all values of a header.
     * @param str the header name, any case
     * @return the values, empty when the header is missing
     */
    List<String> hds(String str) {
        List<String> list = this.h.get(str.toLowerCase(Locale.US));
        return list == null ? new ArrayList() : list;
    }

    /**
     * Renders the status line and headers as text.
     * @return the text, one line each
     */
    String head() {
        StringBuilder sb = new StringBuilder();
        sb.append(this.code).append(' ').append(this.why).append('\n');
        for (Map.Entry<String, List<String>> entry : this.h.entrySet()) {
            Iterator<String> it = entry.getValue().iterator();
            while (it.hasNext()) {
                sb.append(entry.getKey()).append(": ").append(it.next()).append('\n');
            }
        }
        return sb.toString();
    }
}
