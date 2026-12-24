// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

import java.util.List;

/**
 * RFC 6901 JSON pointers: the one builder {@link SecretShapes} names every finding by, public so that
 * a check beside it names its places the same way and never disagrees on an escape. Building escapes each token, so a pointer
 * parsed back into tokens gives the tokens it was built from.
 */
public final class JsonPointers {

    private JsonPointers() {
    }

    /** One token escaped for a pointer: {@code ~} first, then {@code /} (RFC 6901 §3). */
    public static String escape(String token) {
        return token.replace("~", "~0").replace("/", "~1");
    }

    /** The pointer of a path of member names and array indices ({@code ""} is the root). */
    public static String of(List<?> tokens) {
        StringBuilder pointer = new StringBuilder();
        for (Object token : tokens) {
            pointer.append('/').append(escape(token.toString()));
        }
        return pointer.toString();
    }
}
