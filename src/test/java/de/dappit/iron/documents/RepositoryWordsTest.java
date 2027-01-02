// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * What this repository says about itself in words is what holds today: the checks the default branch requires, as its workflows name
 * them, the review it does not require, and who can bypass its ruleset. The rulesets are GitHub's and no test reads them; they were
 * read when these sentences were written (2027-01-02), and a change of a ruleset changes the sentences and this test with it.
 */
class RepositoryWordsTest {

    private static String read(String file) throws IOException {
        return RepositoryFiles.read(file);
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

    /** The README describes the rule of a URL as the vectors pin it: a user is a finding, with a password or without. */
    @Test
    void theReadmeSaysThatAUserInAUrlIsFoundWithoutAPasswordToo() throws IOException {
        String readme = read("README.md");
        assertTrue(readme.contains("the userinfo of a URL (a user, with or without a password)"), "what url-userinfo reads");
        assertFalse(readme.contains("a user and password in a URL"), "a password is not needed for a finding");
        assertEquals("url-userinfo", SecretShapes.rule("ssh://git@host/repository.git"), "as the README says");
    }

    /** One version in four places: the pom, the dependency the README shows, the newest heading of the changelog, and no "Unreleased" left. */
    @Test
    void theVersionOfThePomIsTheOneTheReadmeAndTheChangelogName() throws IOException {
        String pom = read("pom.xml");
        String version = pom.substring(pom.indexOf("<revision>") + "<revision>".length(), pom.indexOf("</revision>"));
        assertEquals("3.0.0", version);
        assertTrue(read("README.md").contains("<artifactId>iron-common-document-shapes</artifactId>\n    <version>" + version + "</version>"),
                "the dependency of the README");
        String changelog = read("CHANGELOG.md");
        assertEquals("## " + version, changelog.lines().filter(line -> line.startsWith("## ")).findFirst().orElseThrow(), "the newest heading");
    }

    @Test
    void theCodeOwnersFileSaysThatTheirReviewIsAskedForAndNotRequired() throws IOException {
        String owners = read(".github/CODEOWNERS");
        assertFalse(owners.contains("requires a code owner's review"), "the ruleset requires no code owner's review");
        assertTrue(owners.contains("does not require"), "asked for, not required");
    }

    /** The test-jar is for the programs that replay the vectors: it holds the vectors, their reader and the replay, and no other test. */
    @Test
    void theTestJarHoldsTheVectorsTheirReaderAndTheReplayAlone() throws IOException {
        String pom = read("pom.xml");
        String jar = pom.substring(pom.indexOf("<id>vectors-test-jar</id>"), pom.indexOf("</execution>", pom.indexOf("<id>vectors-test-jar</id>")));
        List<String> includes = new java.util.ArrayList<>();
        java.util.regex.Matcher include = java.util.regex.Pattern.compile("<include>([^<]+)</include>").matcher(jar);
        while (include.find()) {
            includes.add(include.group(1));
        }
        assertEquals(List.of("vectors/**", "de/dappit/iron/documents/VectorFiles.class", "de/dappit/iron/documents/SecretShapesReplayTest.class"), includes);
    }

    /** Somebody moves the pins: GitHub's updater proposes the actions' commits every week, and the file says which pin a person moves. */
    @Test
    void theActionsPinsHaveAnUpdaterAndTheOmphalosPinIsMovedByHand() throws IOException {
        String updater = read(".github/dependabot.yml");
        assertTrue(updater.contains("package-ecosystem: github-actions"), "the actions' pins are proposed");
        assertTrue(updater.contains("dependency-name: \"dapp-it/ironflow-omphalos*\""), "the pin of omphalos is left to a person");
        assertEquals(1, updater.split("package-ecosystem", -1).length - 1, "the actions are the one ecosystem: no registry holds the parent, so this file reads no pom");
        assertFalse(updater.contains("registries") || updater.contains("groups"), "no registry and no group is named");
        String readme = read("README.md");
        assertTrue(readme.contains(".github/dependabot.yml"), "the README says who moves the pins");
        String ci = read(".github/workflows/ci.yml");
        String commit = ci.substring(ci.indexOf("dignity-scan.yml@") + 17, ci.indexOf("dignity-scan.yml@") + 57);
        List<String> calls = ci.lines().filter(line -> line.contains("uses: dapp-it/ironflow-omphalos/")).map(line -> line.substring(line.indexOf('@'))).toList();
        String release = ci.substring(ci.indexOf("# v", ci.indexOf(commit)) + 3).lines().findFirst().orElseThrow().strip();
        assertEquals(List.of("@" + commit + " # v" + release, "@" + commit + " # v" + release), calls,
                "every reusable workflow of omphalos is called by one commit, named as one release");
        assertTrue(read("pom.xml").contains("<artifactId>iron-open-parent</artifactId>\n        <version>" + release + "</version>"),
                "the parent's version is the release of omphalos the workflows name: " + release);
    }
}
