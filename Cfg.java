// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.util.Xml;
import java.io.IOException;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.json.JSONException;
import org.json.JSONObject;
import org.xmlpull.v1.XmlPullParser;
import org.xmlpull.v1.XmlPullParserException;

/**
 * Flat key/value map of a provisioning config, keyed by slash-joined path.
 */
final class Cfg {
    final LinkedHashMap<String, String> m = new LinkedHashMap<>();
    static final String[] RKEY = {"APPAUTH/Realm", "3GPP_IMS/Realm", "Realm"};
    static final String[] TKEY = {"TemporaryToken", "temporary_token", "temporarytoken", "TOKEN/token", "Token/token", "token"};
    static final String[] VKEY = {"VERS/version", "Vers/version", "version"};
    static final String[] WKEY = {"VERS/validity", "Vers/validity", "validity"};
    static final String[] IKEY = {"XGOOGLE/ImUrl", "ImUrl"};
    static final String[] AKEY = {"XGOOGLE/ReducedFraming/AuthToken", "ReducedFraming/AuthToken"};
    static final String[] DKEY = {"XGOOGLE/kdsUrl", "kdsUrl"};
    static final String[] MKEY = {"XGOOGLE/signedEncryptionIdentityProof", "signedEncryptionIdentityProof"};
    static final String[] CKEY = {"XGOOGLE/acsPublicIdentityKey", "acsPublicIdentityKey"};
    static final String[] FKEY = {"ftHTTPCSURI"};

    /**
     * Makes an empty config.
     */
    Cfg() {
    }

    /**
     * Parses a provisioning xml document into a config.
     * @param str the xml text
     * @return the config
     * @throws IOException when the xml doesn't parse
     */
    static Cfg xml(String str) throws IOException {
        Cfg cfg = new Cfg();
        try {
            XmlPullParser xmlPullParserNewPullParser = Xml.newPullParser();
            xmlPullParserNewPullParser.setInput(new StringReader(str));
            ArrayList arrayList = new ArrayList();
            for (int eventType = xmlPullParserNewPullParser.getEventType(); eventType != 1; eventType = xmlPullParserNewPullParser.next()) {
                if (eventType == 2) {
                    String name = xmlPullParserNewPullParser.getName();
                    if ("characteristic".equals(name)) {
                        String attributeValue = xmlPullParserNewPullParser.getAttributeValue(null, "type");
                        if (attributeValue == null) {
                            attributeValue = "?";
                        }
                        arrayList.add(attributeValue);
                    } else if ("parm".equals(name)) {
                        String attributeValue2 = xmlPullParserNewPullParser.getAttributeValue(null, "name");
                        String attributeValue3 = xmlPullParserNewPullParser.getAttributeValue(null, "value");
                        if (attributeValue2 != null) {
                            LinkedHashMap<String, String> linkedHashMap = cfg.m;
                            String str2 = pth(arrayList) + attributeValue2;
                            if (attributeValue3 == null) {
                                attributeValue3 = "";
                            }
                            linkedHashMap.put(str2, attributeValue3);
                        }
                    }
                } else if (eventType == 3 && "characteristic".equals(xmlPullParserNewPullParser.getName()) && !arrayList.isEmpty()) {
                    arrayList.remove(arrayList.size() - 1);
                }
            }
            return cfg;
        } catch (XmlPullParserException e) {
            throw new IOException("configuration xml failed to parse: " + String.valueOf(e), e);
        }
    }

    /**
     * Parses a provisioning json document into a config.
     * @param str the json text
     * @return the config
     * @throws IOException when the json doesn't parse
     */
    static Cfg json(String str) throws IOException {
        Cfg cfg = new Cfg();
        try {
            walk(cfg, "", new JSONObject(str));
            return cfg;
        } catch (JSONException e) {
            throw new IOException("configuration json failed to parse: " + String.valueOf(e), e);
        }
    }

    /**
     * Flattens a json object into a config, joining nested keys w/ slashes.
     * @param cfg        the config to fill
     * @param str        the key prefix
     * @param jSONObject the object to flatten
     * @throws JSONException when a value can't be read
     */
    private static void walk(Cfg cfg, String str, JSONObject jSONObject) throws JSONException {
        Iterator<String> itKeys = jSONObject.keys();
        while (itKeys.hasNext()) {
            String next = itKeys.next();
            Object obj = jSONObject.get(next);
            if (obj instanceof JSONObject) {
                walk(cfg, str + next + "/", (JSONObject) obj);
            } else {
                cfg.m.put(str + next, String.valueOf(obj));
            }
        }
    }

    /**
     * Joins nested characteristic types into a key prefix.
     * @param list the characteristic types, outermost first
     * @return the prefix w/ a trailing slash, or an empty string for an empty list
     */
    private static String pth(List<String> list) {
        if (list.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        Iterator<String> it = list.iterator();
        while (it.hasNext()) {
            sb.append(it.next()).append('/');
        }
        return sb.toString();
    }

    /**
     * Looks up a value by candidate keys, matching case-insensitively on the full key or its trailing path.
     * @param strArr the candidate keys
     * @return the value / null when no key matches
     */
    String pick(String[] strArr) {
        for (String str : strArr) {
            String lowerCase = str.toLowerCase(Locale.US);
            for (Map.Entry<String, String> entry : this.m.entrySet()) {
                String lowerCase2 = entry.getKey().toLowerCase(Locale.US);
                if (lowerCase2.equals(lowerCase) || lowerCase2.endsWith("/" + lowerCase)) {
                    return entry.getValue();
                }
            }
        }
        return null;
    }

    /**
     * Renders the config as text.
     * @return one {@code key = value} line per entry
     */
    String dump() {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> entry : this.m.entrySet()) {
            sb.append(entry.getKey()).append(" = ").append(entry.getValue()).append('\n');
        }
        return sb.toString();
    }
}
