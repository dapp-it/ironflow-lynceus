// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

import static de.dappit.iron.documents.VectorFiles.STRICT;
import static de.dappit.iron.documents.VectorFiles.resource;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * EVERY vector of {@code secret-shape-vectors.json} (a test resource of this library, the one copy) on {@link SecretShapes}: the rules
 * in the order they are tried, every string, and every document's findings, each a member's RFC 6901 pointer and the rule, in document
 * order, with the rule's own sentence and never the value. The test-jar carries the file, so the same rules written in another
 * language replay the same vectors and cannot drift.
 */
class SecretShapesReplayTest {

    /** The file, read strictly (a duplicate key refused) through VectorFiles' mapper and loader. */
    static final JsonNode VECTORS = STRICT.readTree(resource("/vectors/secret-shape-vectors.json"));

    /** A string vector's text: {@code value}, or its {@code parts} joined (the file holds no credential-shaped literal). */
    static String text(JsonNode vector) {
        if (!vector.has("parts")) {
            return vector.get("value").asString();
        }
        StringBuilder joined = new StringBuilder();
        vector.get("parts").forEach(part -> joined.append(part.asString()));
        return joined.toString();
    }

    static Stream<Arguments> strings() {
        List<Arguments> out = new ArrayList<>();
        VECTORS.get("strings").forEach(v -> out.add(Arguments.of(v.get("about").asString(), v)));
        return out.stream();
    }

    static Stream<Arguments> documents() {
        List<Arguments> out = new ArrayList<>();
        VECTORS.get("documents").forEach(v -> out.add(Arguments.of(out.size(), v)));
        return out.stream();
    }

    @Test
    void theRulesAreTheVectorsRulesInTheirOrder() {
        List<String> rules = new ArrayList<>();
        VECTORS.get("rules").forEach(rule -> rules.add(rule.asString()));
        assertEquals(rules, SecretShapes.RULE_IDS);
    }

    @Test
    void theTokenPrefixesAreTheVectorsListInItsOrder() {
        List<String> prefixes = new ArrayList<>();
        VECTORS.get("tokenPrefixes").forEach(prefix -> prefixes.add(prefix.asString()));
        assertEquals(prefixes, SecretShapes.TOKEN_PREFIXES);
    }

    /** The words that are prose after Bearer or Basic: the vectors' list, in its order, in small letters, each of letters alone. */
    @Test
    void theWordsOfProseAreTheVectorsList() {
        List<String> listed = VECTORS.get("proseWords").valueStream().map(JsonNode::asString).toList();
        assertEquals(listed, SecretShapes.PROSE_WORDS);
        assertEquals(listed.stream().sorted().distinct().toList(), listed, "sorted, no word twice");
        listed.forEach(word -> assertTrue(word.matches("[a-z]+"), word));
    }

    /** The list, and what it does: every sign of it is dropped, and no code point beside one. */
    @Test
    void theUnseenSignsAreTheVectorsListAndEachIsDropped() {
        List<String> listed = VECTORS.get("unseenSigns").valueStream().map(JsonNode::asString).toList();
        assertEquals(listed, SecretShapes.UNSEEN_SIGNS);
        Set<Integer> signs = new HashSet<>();
        listed.forEach(range -> codePoints(range).forEach(signs::add));
        assertTrue(signs.size() > 4_000, "the list was read: " + signs.size());
        for (int sign : signs) {
            for (int c = Math.max(0, sign - 1); c <= sign + 1; c++) {
                assertEquals(signs.contains(c), SecretShapes.readings("a" + Character.toString(c) + "b").contains("ab"),
                        "U+" + Integer.toHexString(c) + " between two letters");
            }
        }
    }

    @Test
    void everyFullWidthFormOfTheVectorsIsReadAsItsAsciiCharacterToo() {
        List<Integer> forms = codePoints(VECTORS.get("fullWidthForms").get(0).asString()).boxed().toList();
        List<Integer> ascii = codePoints(VECTORS.get("fullWidthForms").get(1).asString()).boxed().toList();
        assertEquals(ascii.size(), forms.size());
        for (int i = 0; i < forms.size(); i++) {
            String form = Character.toString(forms.get(i));
            assertEquals(List.of(form, Character.toString(ascii.get(i))), SecretShapes.readings(form));
        }
        for (int beside : List.of(forms.getFirst() - 1, forms.getLast() + 1)) {
            assertEquals(List.of(Character.toString(beside)), SecretShapes.readings(Character.toString(beside)));
        }
    }

    /** The list, and what it does: each of it is read as a space, and no code point beside one. */
    @Test
    void theSpacesAreTheVectorsListAndEachIsReadAsASpace() {
        List<String> listed = VECTORS.get("spaces").valueStream().map(JsonNode::asString).toList();
        assertEquals(listed, SecretShapes.SPACES);
        Set<Integer> spaces = new HashSet<>();
        listed.forEach(range -> codePoints(range).forEach(spaces::add));
        assertEquals(22, spaces.size());
        for (int space : spaces) {
            for (int c = space - 1; c <= space + 1; c++) {
                assertEquals(spaces.contains(c), SecretShapes.readings("a" + Character.toString(c) + "b").contains("a b"),
                        "U+" + Integer.toHexString(c) + " between two letters");
            }
        }
    }

    /** Every string vector again, as a page or a chat may hand it over: the verdict is the one of the text a person sees. */
    @Test
    void noVectorIsHiddenByAnUnseenSignAfterEveryCharacterOrByFullWidthForms() {
        int hidden = 0;
        for (JsonNode vector : VECTORS.get("strings")) {
            String text = text(vector);
            if (vector.get("rule").isNull() || !text.chars().allMatch(c -> c >= ' ' && c <= '~')) {
                continue;
            }
            hidden++;
            String about = vector.get("about").asString();
            String apart = text.replaceAll("(?s)(.)", "$1\u200B");
            StringBuilder wide = new StringBuilder();
            text.chars().forEach(c -> wide.append((char) (c == ' ' ? c : c - '!' + '\uFF01')));
            assertEquals(vector.get("rule").asString(), SecretShapes.rule(apart), about + ", an unseen sign after every character");
            assertEquals(vector.get("rule").asString(), SecretShapes.rule(wide.toString()), about + ", in full-width forms");
        }
        assertTrue(hidden >= 30, "the vectors with a rule were hidden: " + hidden);
    }

    /** The code points of a range of the vectors: {@code 200B-200F}, or one code point. */
    private static IntStream codePoints(String range) {
        String[] ends = range.split("-");
        return IntStream.rangeClosed(Integer.parseInt(ends[0], 16), Integer.parseInt(ends[ends.length - 1], 16));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("strings")
    void everyStringVector(String about, JsonNode vector) {
        JsonNode rule = vector.get("rule");
        assertEquals(rule.isNull() ? null : rule.asString(), SecretShapes.rule(text(vector)), about);
    }

    @ParameterizedTest(name = "document {0}")
    @MethodSource("documents")
    void everyDocumentVectorNamesPointersAndRulesNeverValues(int index, JsonNode vector) {
        List<Map<String, String>> found = new ArrayList<>();
        for (DocumentIssue issue : SecretShapes.issues(vector.get("document"))) {
            assertEquals(SecretShapes.CODE, issue.code());
            String rule = issue.message().substring(issue.message().indexOf('(') + 1, issue.message().indexOf(')'));
            assertEquals(SecretShapes.message(rule), issue.message(), "the rule's own sentence: never a value");
            Map<String, String> one = new LinkedHashMap<>();
            one.put("path", issue.path());
            one.put("rule", rule);
            found.add(one);
        }
        List<Map<String, String>> expected = new ArrayList<>();
        vector.get("findings").forEach(f -> expected.add(Map.of("path", f.get("path").asString(), "rule",
                f.get("rule").asString())));
        assertEquals(expected, found);
    }

    /** The limits every runtime keeps: what one list of findings holds, and how deep the walk reads. */
    @Test
    void theLimitsAreTheVectorsLimits() {
        JsonNode limits = VECTORS.get("limits");
        assertEquals(List.of(limits.get("findings").asInt(), limits.get("pointerCharacters").asInt(), limits.get("depth").asInt()),
                List.of(DocumentWalk.MAX_FINDINGS, DocumentWalk.MAX_POINTER_CHARACTERS, DocumentWalk.MAX_DEPTH));
    }

    /** A document that is not there is not clean. */
    @Test
    void noDocumentIsAFindingAtTheRoot() {
        assertEquals(List.of(new DocumentIssue(DocumentWalk.UNJUDGED, "", SecretShapes.unreadableMessage())), SecretShapes.issues(null));
        assertEquals(SecretShapes.issues(null), SecretShapes.issues(tools.jackson.databind.node.MissingNode.getInstance()));
        assertEquals(List.of(), SecretShapes.issues(JsonNodeFactory.instance.nullNode()), "JSON's null is a value that holds nothing");
    }

    /** Documents the shared file cannot hold. */
    @Test
    void furtherDocuments() {
        JsonNodeFactory nodes = JsonNodeFactory.instance;
        ObjectNode document = nodes.objectNode();
        document.set("a", nodes.binaryNode(new byte[] {7, 8, 9}));
        document.set("b", nodes.pojoNode(new StringBuilder("host=db;pwd=y")));
        document.set("c", nodes.arrayNode().add("plain").add(nodes.binaryNode(new byte[] {1})));
        document.put("d", "plain");
        document.put("e", 42);
        document.put("f", true);
        document.putNull("g");
        document.set("h", nodes.objectNode().put("i", "plain"));

        List<String> found = new ArrayList<>();
        for (DocumentIssue issue : SecretShapes.issues(document)) {
            assertEquals("DOC_UNJUDGED", issue.code(), "written out: a caller of the library reads this text");
            assertFalse(issue.message().contains("pwd=y") || issue.message().contains("host=db"), issue.message());
            found.add(issue.path());
        }
        assertEquals(List.of("/a", "/b", "/c/1"), found);
        assertEquals(List.of(""), SecretShapes.issues(nodes.binaryNode(new byte[] {1})).stream().map(DocumentIssue::path).toList());
    }
}
