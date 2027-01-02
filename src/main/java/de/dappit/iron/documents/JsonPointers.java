// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

import java.util.List;
import java.util.Objects;

/**
 * RFC 6901 JSON pointers: the one builder {@link SecretShapes} names every finding by, public so that
 * a check beside it names its places the same way and never disagrees on an escape. Building escapes each token, so a pointer
 * parsed back into tokens gives the tokens it was built from.
 */
public final class JsonPointers {

    private JsonPointers() {
    }

    /** One token escaped for a pointer: {@code ~} first, then {@code /} (RFC 6901 §3). A null token is refused with a sentence. */
    public static String escape(String token) {
        Objects.requireNonNull(token, "token: a pointer is built from member names and array indices, and null is neither");
        return token.replace("~", "~0").replace("/", "~1");
    }

    /** The pointer of a path of member names and array indices ({@code ""} is the root). A null path or token is refused with a sentence that names its place. */
    public static String of(List<?> tokens) {
        Objects.requireNonNull(tokens, "tokens: the path of a pointer is a list, empty for the root, and null is none");
        StringBuilder pointer = new StringBuilder();
        int at = 0;
        for (Object token : tokens) {
            if (token == null) {
                throw new NullPointerException("token " + at + ": a pointer is built from member names and array indices, and null is neither");
            }
            pointer.append('/').append(escape(token.toString()));
            at++;
        }
        return pointer.toString();
    }
}
