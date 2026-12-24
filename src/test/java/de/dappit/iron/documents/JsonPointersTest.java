// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The one RFC 6901 pointer builder, which {@link SecretShapes} names its findings by.
 */
class JsonPointersTest {

    @Test
    void theRootIsEmptyAndEveryTokenIsEscapedTildeFirstThenSlash() {
        assertEquals("", JsonPointers.of(List.of()));
        assertEquals("/a~1b/m~0n/0/~01", JsonPointers.of(List.of("a/b", "m~n", 0, "~1")));
        assertEquals("/", JsonPointers.of(List.of("")), "an empty member name is a token too");
        // "~" first (RFC 6901 §3): "~1" becomes "~01", which reads back as "~1", never as "/".
        assertEquals("~01", JsonPointers.escape("~1"));
        assertEquals("~10", JsonPointers.escape("/0"));
    }
}
