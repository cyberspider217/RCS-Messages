// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.util.Base64;

/**
 * Holds the Google Messaging signing cert.
 */
final class Crt {
    static final String B64 = "MIIDyzCCArOgAwIBAgIJAIJtyo1Q4AhhMA0GCSqGSIb3DQEBBQUAMHwxCzAJBgNVBAYTAlVTMRMwEQYDVQQIDApDYWxpZm9ybmlhMRYwFAYDVQQHDA1Nb3VudGFpbiBWaWV3MRQwEgYDVQQKDAtHb29nbGUgSW5jLjEQMA4GA1UECwwHQW5kcm9pZDEYMBYGA1UEAwwPZ29vZ2xlbWVzc2FnaW5nMB4XDTE0MDYxNzE5MTkwOVoXDTQxMTEwMjE5MTkwOVowfDELMAkGA1UEBhMCVVMxEzARBgNVBAgMCkNhbGlmb3JuaWExFjAUBgNVBAcMDU1vdW50YWluIFZpZXcxFDASBgNVBAoMC0dvb2dsZSBJbmMuMRAwDgYDVQQLDAdBbmRyb2lkMRgwFgYDVQQDDA9nb29nbGVtZXNzYWdpbmcwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCnv61s7R+sh02GWWWulHsFBkPlsmlcPokO+xUh5rMFFz7keMk+hulRhQT6f702soGDpD2JWOHfpI0SPMIDA8CbZzJ7eiTWV7OszwTp0LEscwMRp8PFvikJFcYny8665rpRuXR4CdJx5tNjBS7mYxo6/8GbaJnh4XlRSP2VUCXszcfXwyKWiNd4C9c5LG6MlpaLyJ/8otvzRdlU0jiR+u6DWkVjqr4QSmBPrKiqgfbNp+Lapw7FJJcktlOl7SWu0JhEfImei0peu6UoI/0LjvfOF7RuE9AL7iAu5dAjhl3qogigB4q0PR3eumaerhA5MN5OEm/okid58lzNivW/6hp/AgMBAAGjUDBOMB0GA1UdDgQWBBQhlydE5Kz1mydBjYDXemYtvaOoGjAfBgNVHSMEGDAWgBQhlydE5Kz1mydBjYDXemYtvaOoGjAMBgNVHRMEBTADAQH/MA0GCSqGSIb3DQEBBQUAA4IBAQBuHPkp9XdBQk6foHh2jGB+AVMrhrY8kF1WpzJuPKvc/aHTWSAXls/dl0hDfR7gXkI+DRCRYb4Kx1JsSLopLXTcvLE3+YHyQMJ9Q5+zI0pLfoqbVQfAzQk3/3xjQGG9R4eG83QDcH0QD0cj5pjgfqiyyC29JrAC9hEL+qJXD5RFbOLsYabVfmR3UcFUXfAupfCUTNjAwmrW8sV1WLKhwXwAQWm0WtqB3S/wWvt28B+god1/jffC1kosEAFgLkXnR/NuBwekwlxejrkbQBYGBHCgPOenVj2a8uHkFPuyCHXnnzDOR1AJmE+K53J9dpE8CJP64AdlA1LC0xDcSi0548Kh";

    /**
     * Decodes the cert.
     * @return the DER bytes
     */
    static byte[] der() {
        return Base64.decode(B64, 0);
    }

    /**
     * Not instantiable.
     */
    private Crt() {
    }
}
