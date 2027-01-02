// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * What this repository says about itself in words is what holds today: the checks the default branch requires, as its workflows name
 * them, the review it does not require, and who can bypass its ruleset. The rulesets are GitHub's and no test reads them; they were
 * read when these sentences were written (2027-01-02), and a change of a ruleset changes the sentences and this test with it.
 */
class RepositoryWordsTest {

    private static String read(String file) throws IOException {
        return Files.readString(Path.of(System.getProperty("iron.open.repository.root"), file));
    }

    @Test
    void theReadmeNamesEveryRequiredCheckAsItsWorkflowNamesIt() throws IOException {
        String readme = read("README.md");
        String tests = read(".github/workflows/ci.yml");
        String scans = read(".github/workflows/scans.yml");
        assertTrue(tests.contains("\n  tests:\n    name: tests\n") && tests.contains("\n  dignity:\n    name: dignity\n"), "the jobs of ci.yml");
        assertTrue(scans.contains("\n  scans:\n    name: scans\n"), "the job of scans.yml");
        for (String check : List.of("`tests / verify`", "`dignity / scan`", "`scans`", "CodeQL")) {
            assertTrue(readme.contains(check), "the README names the required check " + check);
        }
    }

    @Test
    void theReadmeSaysWhichReviewIsRequiredAndWhoCanBypass() throws IOException {
        String readme = read("README.md");
        assertTrue(readme.contains("No approving review is required"), "no approval is required today");
        assertTrue(readme.contains("administrators can bypass"), "the organisation's administrators can bypass the ruleset");
        for (String gone : List.of("with an approving review", "nobody force-pushes", "comes in when code scanning is available", "codeql.yml")) {
            assertFalse(readme.contains(gone), "the README says no more: " + gone);
        }
        assertTrue(readme.contains("CodeQL runs"), "CodeQL runs today");
    }

    @Test
    void theCodeOwnersFileSaysThatTheirReviewIsAskedForAndNotRequired() throws IOException {
        String owners = read(".github/CODEOWNERS");
        assertFalse(owners.contains("requires a code owner's review"), "the ruleset requires no code owner's review");
        assertTrue(owners.contains("does not require"), "asked for, not required");
    }
}
