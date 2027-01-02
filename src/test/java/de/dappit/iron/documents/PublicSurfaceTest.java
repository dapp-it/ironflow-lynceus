// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.ObjectNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;

/** What a caller of the library can rely on beside the rules: a list nobody changes, a sentence for a null, and the codes by name. */
class PublicSurfaceTest {

    private static final JsonNodeFactory NODES = JsonNodeFactory.instance;

    @Test
    void noListOfFindingsCanBeChanged() {
        JsonNode found = NODES.arrayNode().add("pwd=x");
        for (List<DocumentIssue> issues : List.of(SecretShapes.issues(null), SecretShapes.issues(NODES.arrayNode()), SecretShapes.issues(found))) {
            assertThrows(UnsupportedOperationException.class, issues::clear);
            assertEquals(false, issues.contains(null), "every list answers a question about a null the same way");
            assertThrows(UnsupportedOperationException.class, () -> issues.sort(null));
            assertThrows(UnsupportedOperationException.class, () -> issues.add(new DocumentIssue("CODE", "", "a sentence")));
        }
        assertEquals(1, SecretShapes.issues(found).size());
    }

    @Test
    void aNullWhereATextBelongsIsRefusedWithASentence() {
        assertTrue(assertThrows(NullPointerException.class, () -> SecretShapes.rule(null)).getMessage().startsWith("text: "));
        assertTrue(assertThrows(NullPointerException.class, () -> JsonPointers.escape(null)).getMessage().startsWith("token: "));
        assertTrue(assertThrows(NullPointerException.class, () -> JsonPointers.of(null)).getMessage().startsWith("tokens: "));
        assertTrue(assertThrows(NullPointerException.class, () -> JsonPointers.of(Arrays.asList("a", null))).getMessage().startsWith("token 1: "));
    }

    @Test
    void theCodeOfWhatWasNotJudgedHasAName() {
        assertEquals("DOC_UNJUDGED", SecretShapes.UNJUDGED);
        assertEquals(SecretShapes.UNJUDGED, SecretShapes.issues(null).getFirst().code());
        assertEquals(SecretShapes.UNJUDGED, SecretShapes.issues(NODES.binaryNode(new byte[] {1})).getFirst().code());
    }

    /** One finding per member: two members whose names are shaped like a secret are two findings at the object that holds them. */
    @Test
    void twoNamesInOneObjectAreTwoEqualFindings() {
        JsonNode document = NODES.objectNode().set("a", NODES.objectNode().put("pwd=x", 1).put("pwd=y", 2));
        List<DocumentIssue> issues = SecretShapes.issues(document);
        assertEquals(List.of("/a", "/a"), issues.stream().map(DocumentIssue::path).toList());
        assertEquals(issues.get(0), issues.get(1));
    }

    /** A finding says which rule made it, beside its sentence: a rule of the list, or one of the three that say what was not judged. */
    @Test
    void aFindingNamesItsRule() {
        ObjectNode found = NODES.objectNode();
        found.put("a", "host=db;password=x");
        DocumentIssue secret = SecretShapes.issues(found).getFirst();
        assertEquals("connection-password", secret.rule());
        assertTrue(SecretShapes.RULE_IDS.contains(secret.rule()));
        assertEquals(SecretShapes.message(secret.rule()), secret.message());
        assertEquals(SecretShapes.UNREADABLE, SecretShapes.issues(null).getFirst().rule());
        assertEquals(SecretShapes.UNREADABLE, SecretShapes.issues(NODES.binaryNode(new byte[] {1})).getFirst().rule());
        assertEquals(List.of("unreadable", "too-many", "too-deep"), List.of(SecretShapes.UNREADABLE, SecretShapes.TOO_MANY, SecretShapes.TOO_DEEP));

        JsonNode deep = NODES.textNode("x");
        for (int i = 0; i <= DocumentWalk.MAX_DEPTH; i++) {
            deep = NODES.arrayNode().add(deep);
        }
        DocumentIssue tooDeep = SecretShapes.issues(deep).getLast();
        assertEquals(List.of(SecretShapes.UNJUDGED, SecretShapes.TOO_DEEP), List.of(tooDeep.code(), tooDeep.rule()));

        ArrayNode many = NODES.arrayNode();
        for (int i = 0; i <= DocumentWalk.MAX_FINDINGS; i++) {
            many.add("pwd=x");
        }
        DocumentIssue tooMany = SecretShapes.issues(many).getLast();
        assertEquals(List.of(SecretShapes.UNJUDGED, SecretShapes.TOO_MANY), List.of(tooMany.code(), tooMany.rule()));
    }

    /** A finding has a code and a place; a check beside this one that names no rule builds it from three parts. */
    @Test
    void aFindingWithoutACodeOrAPlaceIsRefusedWithASentence() {
        assertTrue(assertThrows(NullPointerException.class, () -> new DocumentIssue(null, "", "m", "r")).getMessage().startsWith("code: "));
        assertTrue(assertThrows(NullPointerException.class, () -> new DocumentIssue("C", null, "m", "r")).getMessage().startsWith("path: "));
        assertTrue(assertThrows(NullPointerException.class, () -> new DocumentIssue("C", null, "m")).getMessage().startsWith("path: "));
        DocumentIssue beside = new DocumentIssue("C", "/a", "m");
        assertEquals(null, beside.rule());
        assertEquals(new DocumentIssue("C", "/a", "m", null), beside);
        assertEquals("DocumentIssue[code=C, path=/a, message=m, rule=null]", beside.toString());
        assertEquals("DocumentIssue[code=C, path=/a, message=m, rule=jwt]", new DocumentIssue("C", "/a", "m", "jwt").toString());
    }
}
