// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** How a test reads a file of this repository: from its root, as text with the line ends of git. */
final class RepositoryFiles {

    /** The property the open parent's build gives every test: the folder of the repository. */
    static final String ROOT = "iron.open.repository.root";

    private RepositoryFiles() {
    }

    /**
     * The folder of the repository: the one the build names, or, for a test started without the build (an IDE), the nearest folder at or above the
     * one it runs in that holds the file registry.
     */
    static Path root() {
        String given = System.getProperty(ROOT);
        if (given != null) {
            return Path.of(given);
        }
        for (Path at = Path.of("").toAbsolutePath(); at != null; at = at.getParent()) {
            if (Files.isRegularFile(at.resolve("docs/registry/files.yaml"))) {
                return at;
            }
        }
        throw new IllegalStateException("no folder at or above " + Path.of("").toAbsolutePath() + " holds docs/registry/files.yaml: start the test "
                + "inside the repository, or name its folder in the system property " + ROOT);
    }

    /** A text as git holds it: a checkout on Windows may end each line with a carriage return and a line feed. */
    static String asGitHoldsIt(String text) {
        return text.replace("\r\n", "\n");
    }

    /** The text of a file of the repository, named from its root. */
    static String read(String file) throws IOException {
        return asGitHoldsIt(Files.readString(root().resolve(file)));
    }
}
