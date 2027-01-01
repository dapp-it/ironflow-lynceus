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

    /** A finding stands on one line of a log, whatever the names of the document hold; its pointer stays the one of RFC 6901. */
    @Test
    void aFindingIsOneLineAsText() {
        for (int c : new int[] {0, '\t', '\n', 0x0B, '\r', 0x1B, 0x1F, 0x7F, 0x80, 0x85, 0x9F, 0x2028, 0x2029, 0x202E, 0x2066}) {
            String pointer = JsonPointers.of(List.of("a" + (char) c + "b"));
            DocumentIssue issue = new DocumentIssue("CODE", pointer, "a sentence" + (char) c);
            String shown = String.format("\\u%04x", c);
            assertEquals("DocumentIssue[code=CODE, path=/a" + shown + "b, message=a sentence" + shown + "]", issue.toString());
            assertEquals("/a" + (char) c + "b", issue.path());
        }
        assertEquals("DocumentIssue[code=CODE, path=/a b~0~1\u00e4\u00a0\\n, message=null]",
                new DocumentIssue("CODE", JsonPointers.of(List.of("a b~/\u00e4\u00a0\\n")), null).toString(), "every other character as it is");
    }
}
