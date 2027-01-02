// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.List;
import java.util.Random;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;

/**
 * The {@code jwt} and {@code url-userinfo} rules run in time linear in the text: their regexes backtrack from every start of a long run, 33 K characters of
 * {@code eyJ} repeated took 1.1 s and four times as long per doubling, and a scan nothing interrupts pins the thread
 * of whoever scans a hostile document text. The verdicts are the regexes', held by a differential test against them
 * over short texts of a small alphabet, and by the shared vectors ({@link SecretShapesReplayTest}). The signing-key
 * alternative of {@code token-prefix} was measured with the same kind of text and is not quadratic (a start cannot
 * reach into another start's run), so its test is a guard and not a fix. No credential-shaped literal is written
 * here: every long text is built at run time.
 */
class SecretShapesLinearTest {

    /** The header start of a JWT, spelled in two parts so that no source line holds the shape. */
    private static final String EYJ = "ey" + "J";

    /** The {@code url-userinfo} rule as it was written: the oracle of its differential test. */
    private static final Pattern USERINFO_REGEX = Pattern.compile("[A-Za-z][A-Za-z0-9+.-]*://[^/ \\t\\r\\n?#@]+@");

    /** The {@code jwt} rule as a regex, the oracle of its differential test: the signature has four characters or more, or none (an unsecured token). */
    private static final Pattern JWT_REGEX = Pattern
            .compile("eyJ[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]{4,}\\.(?:[A-Za-z0-9_-]{4,}|(?![A-Za-z0-9_-]))");

    /**
     * The limit of one scan of about a million characters. It is wide, because a busy machine is no fault of a rule: a linear scan takes
     * a fraction of a second, and one that read a run again from each of its starts would take minutes.
     */
    private static final Duration LIMIT = Duration.ofSeconds(20);

    private static void within(Duration limit, String about, Runnable scan) {
        assertTimeoutPreemptively(limit, scan::run, about);
    }

    @Test
    void aLongRunOfJwtHeadersIsScannedInLinearTime() {
        String turnCap = EYJ.repeat(110_000);
        within(LIMIT, "330 K characters of the header start: " + turnCap.length(),
                () -> assertNull(SecretShapes.rule(turnCap)));
        String past = EYJ.repeat(330_000);
        within(LIMIT, "a million characters of the header start: " + past.length(),
                () -> assertNull(SecretShapes.rule(past)));
        String dots = (EYJ + "abcd.").repeat(150_000);
        within(LIMIT, "a header and a payload over and over",
                () -> assertEquals("jwt", SecretShapes.rule(dots)));
        String openSecond = EYJ + "abcd." + EYJ.repeat(150_000);
        within(LIMIT, "a second run that never ends",
                () -> assertNull(SecretShapes.rule(openSecond)));
        String shortThird = (EYJ + "abcd.xxxx.ab ").repeat(75_000);
        within(LIMIT, "a third run one character short, over and over",
                () -> assertNull(SecretShapes.rule(shortThird)));
        assertEquals("jwt", SecretShapes.rule(EYJ.repeat(300_000) + ".abcd.abcd"),
                "the match is still found at the end of a long run");
    }

    @Test
    void aLongRunOfSchemeCharactersIsScannedInLinearTime() {
        for (String run : new String[] {"a", "a1", "ab+", "x.-"}) {
            String text = run.repeat(1_000_000 / run.length());
            within(LIMIT, "a run of " + text.length() + " characters",
                    () -> assertNull(SecretShapes.rule(text)));
        }
        String many = "a://".repeat(250_000);
        within(LIMIT, "many scheme separators and no userinfo",
                () -> assertNull(SecretShapes.rule(many)));
        String userinfoRun = "a://" + "b".repeat(1_000_000);
        within(LIMIT, "an open userinfo with no at sign",
                () -> assertNull(SecretShapes.rule(userinfoRun)));
        assertEquals("url-userinfo", SecretShapes.rule("a".repeat(1_000_000) + "://user@host"),
                "the match is still found at the end of a long run");
    }

    @Test
    void theSigningKeyTokenWasNeverQuadraticAndStaysSo() {
        for (String unit : new String[] {"signkey-a-", "signkey-", "signkey-abc-" + "0123456789abcdef012-",
                "signkey-a-" + "0123456789abcdef012"}) {
            String text = unit.repeat(1_000_000 / unit.length());
            within(LIMIT, "signkey texts of " + text.length() + " characters, unit " + unit,
                    () -> SecretShapes.rule(text));
        }
        assertEquals("token-prefix", SecretShapes.rule("signkey-ab-" + "0123456789abcdef0123"));
    }

    /**
     * One line of a million characters, for every rule the text that makes it read the most: no pattern runs away on it. A scan that read
     * a run again from each of its starts would take minutes; the limit is wide, because a busy machine is no fault of a rule.
     */
    @Test
    void oneLineOfAMillionCharactersIsScannedInLinearTime() {
        int million = 1_000_000;
        for (String unit : List.of("a", "Aa1", "a/", "/", "abcdefghijABCDEFGHIJ0123456789a/", EYJ, "a://", "-----BEGIN ", "hv" + "s.a", "xox" + "b.",
                "gh" + "p_abc.", "pwd ", "Bearer ", " ", "\u200B", "a\u200B", "\u200B/", "\uFF41", "\u200B\uFF0F", "\u00A0", "a\u3000", "Aa1-", "A2", "a1b2c3", "\uDB40\uDC41", "\uDB40", "\u4E2D")) {
            String line = unit.repeat(million / unit.length());
            within(Duration.ofSeconds(20), "a line of the unit U+" + Integer.toHexString(unit.codePointAt(0)) + ", " + unit.length()
                    + " characters long", () -> SecretShapes.rule(line));
        }
        for (String start : List.of("-----BEGIN ", "hv" + "s.", "signkey-", "AI" + "za", "github" + "_pat_.")) {
            within(Duration.ofSeconds(20), "a million letters after a start", () -> SecretShapes.rule(start + "A".repeat(million) + "."));
            within(Duration.ofSeconds(20), "a million small letters after a start", () -> SecretShapes.rule(start + "a".repeat(million) + "."));
        }
        for (String start : List.of("Bearer", "password", "password=")) {
            within(Duration.ofSeconds(20), "a million blanks after a word", () -> SecretShapes.rule(start + " ".repeat(million)));
        }
        assertEquals("token-prefix", SecretShapes.rule("a/\u200B".repeat(million / 3) + " gh" + "p_" + "a\u200B".repeat(30)),
                "the match is still found at the end of the line");
    }

    /** {@code count} strings shaped like a secret, below {@code levels} members of one name. */
    private static JsonNode secretsBelow(int levels, String name, int count) {
        ArrayNode secrets = JsonNodeFactory.instance.arrayNode();
        for (int i = 0; i < count; i++) {
            secrets.add("pwd=x");
        }
        JsonNode document = secrets;
        for (int i = 0; i < levels; i++) {
            document = JsonNodeFactory.instance.objectNode().set(name, document);
        }
        return document;
    }

    private static long pointerCharacters(List<DocumentIssue> issues) {
        return issues.stream().mapToLong(issue -> issue.path().length()).sum();
    }

    /** What follows the last finding of a list that ended before the document did. */
    private static void assertEndsUnjudged(List<DocumentIssue> issues) {
        DocumentIssue end = issues.getLast();
        assertEquals(List.of(DocumentWalk.UNJUDGED, ""), List.of(end.code(), end.path()));
        assertTrue(end.message().contains("(too-many)"), end.message());
        assertTrue(issues.subList(0, issues.size() - 1).stream().allMatch(issue -> issue.code().equals(SecretShapes.CODE)));
    }

    @Test
    void aListOfFindingsHoldsSoManyAndSaysWhenItEnded() {
        int most = DocumentWalk.MAX_FINDINGS;
        List<DocumentIssue> whole = SecretShapes.issues(secretsBelow(0, "", most));
        assertEquals(most, whole.size());
        assertEquals("/" + (most - 1), whole.getLast().path(), "a list that holds every finding ends with the last of them");
        for (int more : new int[] {1, 2, most}) {
            List<DocumentIssue> ended = SecretShapes.issues(secretsBelow(0, "", most + more));
            assertEquals(most + 1, ended.size());
            assertEndsUnjudged(ended);
        }
    }

    /** What the findings hold grows no faster than the document: their pointers have one limit together. */
    @Test
    void thePointersOfAListHaveALimitTogether() {
        int most = DocumentWalk.MAX_POINTER_CHARACTERS;
        for (int count : new int[] {1_000, 2_000, 4_000, 8_000}) {
            within(Duration.ofSeconds(20), count + " findings below a long name", () -> {
                List<DocumentIssue> issues = SecretShapes.issues(secretsBelow(1, "a".repeat(40_000), count));
                assertTrue(pointerCharacters(issues) <= most, "the pointers hold " + pointerCharacters(issues));
                assertEquals(25, issues.size(), "24 pointers of 40,000 characters and the end");
                assertEndsUnjudged(issues);
            });
        }
        within(Duration.ofSeconds(20), "20,000 findings below 20 long names", () -> {
            List<DocumentIssue> issues = SecretShapes.issues(secretsBelow(20, "a".repeat(49_000), 20_000));
            assertTrue(pointerCharacters(issues) <= most);
            assertEquals(2, issues.size());
            assertEndsUnjudged(issues);
        });
        List<DocumentIssue> none = SecretShapes.issues(secretsBelow(1, "a".repeat(most), 1));
        assertEquals(1, none.size(), "a first pointer longer than the limit: the end alone");
        assertEndsUnjudged(none);
        assertEquals(most, pointerCharacters(SecretShapes.issues(secretsBelow(1, "a".repeat(most - 3), 1))), "the limit itself is held");
    }

    @Test
    void whatLiesBelowTheDeepestLevelIsAFindingAndTheRestIsJudged() {
        JsonNodeFactory nodes = JsonNodeFactory.instance;
        int most = DocumentWalk.MAX_DEPTH;
        for (int levels : new int[] {most, most + 1, 200_000}) {
            JsonNode deep = nodes.stringNode("pwd=x");
            for (int i = 1; i < levels; i++) {
                deep = nodes.arrayNode().add(deep);
            }
            List<DocumentIssue> issues = SecretShapes.issues(nodes.arrayNode().add(deep).add("pwd=y"));
            assertEquals(2, issues.size());
            assertEquals("/0".repeat(most), issues.getFirst().path());
            assertEquals(levels == most ? SecretShapes.CODE : DocumentWalk.UNJUDGED, issues.getFirst().code());
            assertEquals(levels > most, issues.getFirst().message().contains("(too-deep)"));
            assertEquals(List.of(SecretShapes.CODE, "/1"), List.of(issues.getLast().code(), issues.getLast().path()));
        }
        JsonNode empty = nodes.objectNode();
        for (int i = 0; i < most; i++) {
            empty = nodes.arrayNode().add(empty);
        }
        assertEquals(List.of(), SecretShapes.issues(empty), "nothing lies below an empty object");
    }

    /** The texts that make the header's name, the three words of a password and a signature that is too short read the most. */
    @Test
    void theHeadersNameAPasswordsWordsAndAShortSignatureAreScannedInLinearTime() {
        int million = 1_000_000;
        for (String unit : List.of("Authorization:", "Authorization: ", "authorization: x ", "Authorization: Token ", "authorization=\"", "Authorization",
                "passwd", "passwd ", "PASSWD =", "xpassword\t", EYJ + "abcd.abcd.ab ", EYJ + "abcd.abcd", "9X", "a0b", "A0-", "a1b2c3d4_")) {
            String line = unit.repeat(million / unit.length());
            within(Duration.ofSeconds(20), "a line of the unit " + unit.strip() + ", " + unit.length() + " characters long", () -> SecretShapes.rule(line));
        }
        for (String start : List.of("Authorization: ", "Authorization: Token", "Authorization:", "passwd", "passwd=")) {
            within(Duration.ofSeconds(20), "a million letters after " + start, () -> SecretShapes.rule(start + "A".repeat(million) + "."));
            within(Duration.ofSeconds(20), "a million blanks after " + start, () -> SecretShapes.rule(start + " ".repeat(million)));
            within(Duration.ofSeconds(20), "a million tabs after " + start, () -> SecretShapes.rule(start + "\t".repeat(million)));
        }
        assertEquals("jwt", SecretShapes.rule((EYJ + "abcd.abcd.ab ").repeat(million / 16) + EYJ + "abcd.abcd."), "the match is still found at the end of the line");
        assertEquals("auth-header", SecretShapes.rule("Authorization: ".repeat(million / 15) + "Authorization: Token " + "a1".repeat(6)),
                "the match is still found at the end of the line");
        assertEquals("high-entropy", SecretShapes.rule("a0".repeat(million / 2) + "_" + "9xk2m0q8zp1l7v5t" + "3r6n4b8y0w2c9d1f"),
                "the match is still found at the end of the line");
    }

    /** Every family of token prefixes, a trace context and the start of a key's header: a text of near misses is read once. */
    @Test
    void everyTokenFamilyATraceContextAndAHeadersStartAreScannedInLinearTime() {
        int million = 1_000_000;
        for (String unit : List.of("AK" + "IA", "AS" + "IA0", "xox" + "b-", "xox" + "a.", "gl" + "pat-", "gl" + "pat-a", "np" + "m_", "np" + "m_a1",
                "sk" + "_live_", "rk" + "_live_a", "00-", "0a-", "00-0123456789abcdef", "-----BEGIN PRIVATE KE", "-----BEGIN PRIVATE KE-----",
                "Bearer x.", "Bearer x....... ", "pwd={{ name ", "pwd=\" ", "pwd=\";", "pwd=${X},", "pwd=${X}\"", "pwd=\"${X} ", "pwd=\"\n", "pwd=\"* ",
                "pwd=`${X}` ", "Basic settings-page ", "Bearer authenticationx ", "pwd=\"\"\" ", "pwd=*\" ", "pwd=\"\\\" ", "pwd=\"'\n")) {
            String line = unit.repeat(million / unit.length());
            within(Duration.ofSeconds(20), "a line of the unit " + unit.strip() + ", " + unit.length() + " characters long", () -> SecretShapes.rule(line));
        }
        for (String start : List.of("AK" + "IA", "xox" + "b-", "gl" + "pat-", "np" + "m_", "sk" + "_live_", "00-", "Bearer x", "pwd={{ name", "pwd=\"", "pwd=${X}", "pwd=\"${X}", "pwd=\"*")) {
            for (String sign : List.of("a", "0", "-", ".", " ", "}", "\"", ",", "\n", "* ", "\" ", "\"\"\"\n", "\\\"", "'\" ")) {
                within(Duration.ofSeconds(20), "a million of " + sign + " after " + start, () -> SecretShapes.rule(start + sign.repeat(million)));
            }
        }
        assertEquals("connection-password", SecretShapes.rule("pwd=${X}, ".repeat(million / 10) + "pwd=${X},x"), "the match is still found at the end of the line");
        assertEquals("auth-header", SecretShapes.rule("Bearer straightforward ".repeat(million / 23) + "Bearer " + "q".repeat(21)),
                "the match is still found at the end of the line");
    }

    /** A finding as text and a pointer are made in one pass over a name, whatever the name holds. */
    @Test
    void aFindingAsTextAndAPointerAreMadeInLinearTime() {
        int million = 1_000_000;
        for (String unit : List.of("a", "\u0000", "\u200B", "\u2028", "\uDB40\uDC41", "\uD83D", "\uDC41", "\\u", "~", "/", "~1")) {
            String name = unit.repeat(million / unit.length());
            within(Duration.ofSeconds(20), "a finding as text, a name of the unit U+" + Integer.toHexString(unit.codePointAt(0)),
                    () -> new DocumentIssue("CODE", name, name).toString());
            within(Duration.ofSeconds(20), "a pointer, a token of the unit U+" + Integer.toHexString(unit.codePointAt(0)),
                    () -> JsonPointers.of(List.of(JsonPointers.escape(name), name)));
        }
        within(Duration.ofSeconds(20), "a pointer of a million tokens", () -> JsonPointers.of(java.util.Collections.nCopies(million, "a/~")));
    }

    /** Prose after a scheme's name, references and empty values after a password's word, and names in mixed case: each is read once. */
    @Test
    void proseReferencesAndNamesAreScannedInLinearTime() {
        int million = 1_000_000;
        for (String unit : List.of("basic authentication ", "Bearer information", "bearer bearer ", "Authorization: Bearer documentation ", "basic a-",
                "Basic  ", "basic authentication.", "pwd=${X} ", "password=\"\" ", "pwd==", "pwd=${", "pwd={{", "password={{ x }} ", "pwd=?;",
                "getCustomerOrders2", "Ab1cdefgh", "abcdA1", "/getCustomerOrdersByRegion2024")) {
            String line = unit.repeat(million / unit.length());
            within(Duration.ofSeconds(20), "a line of the unit " + unit.strip() + ", " + unit.length() + " characters long", () -> SecretShapes.rule(line));
        }
        for (String start : List.of("Bearer ", "Authorization: Bearer ", "Authorization: Token ", "basic")) {
            within(Duration.ofSeconds(20), "a million small letters after " + start, () -> assertEquals(start.endsWith(" ") ? "auth-header" : null,
                    SecretShapes.rule(start + "a".repeat(million)), "a million letters are no word"));
            within(Duration.ofSeconds(20), "a million words after " + start, () -> assertEquals(start.equals("Authorization: Bearer ") ? "auth-header" : null,
                    SecretShapes.rule(start + "information-".repeat(million / 12) + "page"), "words are prose, but not after the header's name and Bearer"));
            within(Duration.ofSeconds(20), "a million words with hyphens after " + start, () -> SecretShapes.rule(start + "a-".repeat(million / 2)));
        }
        for (String start : List.of("pwd=", "pwd=${", "pwd={{", "password=\"")) {
            within(Duration.ofSeconds(20), "a million signs after " + start, () -> assertEquals(start.endsWith("{") ? "connection-password" : null,
                    SecretShapes.rule(start + "*".repeat(million)), "stars alone are a mask; a brace and stars are signs that differ"));
            within(Duration.ofSeconds(20), "a million blanks after " + start, () -> SecretShapes.rule(start + " ".repeat(million)));
            within(Duration.ofSeconds(20), "a million letters after " + start, () -> SecretShapes.rule(start + "A".repeat(million)));
        }
        assertEquals("auth-header", SecretShapes.rule("basic authentication ".repeat(million / 21) + "Basic " + "dXNlcjpw" + "YXNz"),
                "the match is still found at the end of the line");
        assertEquals("connection-password", SecretShapes.rule("pwd=${X} ".repeat(million / 9) + "pwd=x"), "the match is still found at the end of the line");
        assertEquals("high-entropy", SecretShapes.rule("getCustomerOrders2".repeat(million / 18) + "_" + "Zx9Qw2Er7Ty4Ui1O" + "p6As3Df8Gh5Jk0Lm"),
                "the match is still found at the end of the line");
    }

    @Test
    void theJwtVerdictIsTheRegexsOnEveryShortTextOfTheAlphabet() {
        String[] alphabet = {EYJ, EYJ, EYJ, "a", "b", "Z", "1", "_", "-", ".", ".", ".", " ", "\u00e9", EYJ + "abcd",
                "abcd", "abcd.", "..", EYJ + ".", "ey", "yJ", "J"};
        Random random = new Random(5094);
        int found = 0;
        for (int i = 0; i < 200_000; i++) {
            StringBuilder text = new StringBuilder();
            int length = 1 + random.nextInt(14);
            for (int c = 0; c < length; c++) {
                text.append(alphabet[random.nextInt(alphabet.length)]);
            }
            String s = text.toString();
            if (JWT_REGEX.matcher(s).find()) {
                found++;
                assertEquals("jwt", SecretShapes.rule(s), "text " + s);
            } else {
                assertNotEquals("jwt", SecretShapes.rule(s), "text " + s);
            }
        }
        assertTrue(found >= 1_000 && found <= 199_000, "the sample holds matches and non-matches both: " + found);
    }

    @Test
    void theUserinfoVerdictIsTheRegexsOnEveryShortTextOfTheAlphabet() {
        String[] alphabet = {"a", "a", "b", "Z", "1", "+", ".", "-", ":", "/", "@", "@", " ", "?", "#", "\n", "\t",
                "\u00e9", "://", "://", "a://", "x@"};
        Random random = new Random(5094 + 1);
        int found = 0;
        for (int i = 0; i < 100_000; i++) {
            StringBuilder text = new StringBuilder();
            int length = 1 + random.nextInt(14);
            for (int c = 0; c < length; c++) {
                text.append(alphabet[random.nextInt(alphabet.length)]);
            }
            String s = text.toString();
            String shown = s.replace("\n", "\\n").replace("\t", "\\t");
            if (USERINFO_REGEX.matcher(s).find()) {
                found++;
                assertEquals("url-userinfo", SecretShapes.rule(s), "text " + shown);
            } else {
                assertNotEquals("url-userinfo", SecretShapes.rule(s), "text " + shown);
            }
        }
        assertTrue(found >= 1_000 && found <= 99_000, "the sample holds matches and non-matches both: " + found);
    }
}
