// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.List;
import org.junit.jupiter.api.Test;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.exc.StreamReadException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The example of this repository's README runs as it stands there, and finds what the README says. */
class ReadmeExampleTest {

    @Test
    void theExampleOfTheReadmeRuns() throws Exception {
        // the README's example
        JsonMapper json = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();
        JsonNode document = json.readTree("""
                {"name": "orders", "database": "postgres://app:changeme@db/orders"}
                """);

        List<DocumentIssue> secrets = SecretShapes.issues(document);
        // the README's example
        assertEquals(List.of("/database"), secrets.stream().map(DocumentIssue::path).toList());
        assertFalse(secrets.toString().contains("changeme"), "a finding never holds the value");
        assertThrows(StreamReadException.class, () -> json.readTree("""
                {"database": "postgres://app:changeme@db/orders", "database": "none"}
                """), "a member name that comes twice is refused");
    }

    @Test
    void theReadmeShowsTheLinesBetweenTheTwoMarksWordForWord() throws IOException {
        String source = RepositoryFiles.read("src/test/java/de/dappit/iron/documents/ReadmeExampleTest.java");
        String example = source.split("// the README's example\n")[1].stripIndent().stripTrailing();
        assertTrue(RepositoryFiles.read("README.md").contains("```java\n" + example + "\n```\n"), "README.md shows this example");
    }
}
