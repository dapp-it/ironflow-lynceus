// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.util.List;
import org.junit.jupiter.api.Test;

/** The tests read this repository the same way in every checkout: with the line ends of Windows, and started outside Maven. */
class RepositoryFilesTest {

    @Test
    void aCheckoutWithTheLineEndsOfWindowsReadsAsGitHoldsIt() {
        assertEquals("one\ntwo\n\nthree", RepositoryFiles.asGitHoldsIt("one\r\ntwo\r\n\r\nthree"));
        assertEquals("a\rb", RepositoryFiles.asGitHoldsIt("a\rb"), "a carriage return alone is a character of the text");
    }

    /** An IDE starts a test in the module's folder or below it, without the property of the open parent's build. */
    @Test
    void theRootIsFoundWithoutThePropertyOfTheBuild() throws IOException {
        String given = System.getProperty(RepositoryFiles.ROOT);
        try {
            System.clearProperty(RepositoryFiles.ROOT);
            assertTrue(Files.isRegularFile(RepositoryFiles.root().resolve("docs/registry/files.yaml")), "the root holds the file registry");
            if (given != null) {
                assertEquals(java.nio.file.Path.of(given).toRealPath(), RepositoryFiles.root().toRealPath());
            }
        } finally {
            if (given != null) {
                System.setProperty(RepositoryFiles.ROOT, given);
            }
        }
    }

    /** Git checks every text out with a line feed, whatever the machine's settings say, and never holds what Python compiles. */
    @Test
    void gitKeepsLineFeedsAndLeavesCompiledScannersOut() throws IOException {
        assertTrue(Files.isRegularFile(RepositoryFiles.root().resolve(".gitattributes")), ".gitattributes is there");
        assertTrue(List.of(RepositoryFiles.read(".gitattributes").split("\n")).contains("* text=auto eol=lf"), "every text with a line feed");
        assertTrue(List.of(RepositoryFiles.read(".gitignore").split("\n")).contains("__pycache__/"), "what the scanners leave behind");
    }
}
