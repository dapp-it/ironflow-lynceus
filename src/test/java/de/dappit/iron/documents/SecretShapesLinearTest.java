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

    /** The {@code jwt} rule as it was written: the oracle of its differential test. */
    private static final Pattern JWT_REGEX = Pattern
            .compile("eyJ[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]{4,}");

    private static void within(Duration limit, String about, Runnable scan) {
        assertTimeoutPreemptively(limit, scan::run, about);
    }

    @Test
    void aLongRunOfJwtHeadersIsScannedInLinearTime() {
        String turnCap = EYJ.repeat(11_000);
        within(Duration.ofMillis(500), "33 K characters of the header start: " + turnCap.length(),
                () -> assertNull(SecretShapes.rule(turnCap)));
        String past = EYJ.repeat(33_000);
        within(Duration.ofSeconds(1), "100 K characters of the header start: " + past.length(),
                () -> assertNull(SecretShapes.rule(past)));
        String dots = (EYJ + "abcd.").repeat(30_000);
        within(Duration.ofSeconds(1), "a header and a payload over and over",
                () -> assertEquals("jwt", SecretShapes.rule(dots)));
        String openSecond = EYJ + "abcd." + EYJ.repeat(30_000);
        within(Duration.ofSeconds(1), "a second run that never ends",
                () -> assertNull(SecretShapes.rule(openSecond)));
        String shortThird = (EYJ + "abcd.xxxx.ab ").repeat(15_000);
        within(Duration.ofSeconds(1), "a third run one character short, over and over",
                () -> assertNull(SecretShapes.rule(shortThird)));
        assertEquals("jwt", SecretShapes.rule(EYJ.repeat(50_000) + ".abcd.abcd"),
                "the match is still found at the end of a long run");
    }

    @Test
    void aLongRunOfSchemeCharactersIsScannedInLinearTime() {
        for (String run : new String[] {"a", "a1", "ab+", "x.-"}) {
            String text = run.repeat(40_000 / run.length());
            within(Duration.ofSeconds(1), "a run of " + text.length() + " characters",
                    () -> assertNull(SecretShapes.rule(text)));
        }
        String many = "a://".repeat(25_000);
        within(Duration.ofSeconds(1), "many scheme separators and no userinfo",
                () -> assertNull(SecretShapes.rule(many)));
        String userinfoRun = "a://" + "b".repeat(100_000);
        within(Duration.ofSeconds(1), "an open userinfo with no at sign",
                () -> assertNull(SecretShapes.rule(userinfoRun)));
        assertEquals("url-userinfo", SecretShapes.rule("a".repeat(40_000) + "://user@host"),
                "the match is still found at the end of a long run");
    }

    @Test
    void theSigningKeyTokenWasNeverQuadraticAndStaysSo() {
        for (String unit : new String[] {"signkey-a-", "signkey-", "signkey-abc-" + "0123456789abcdef012-",
                "signkey-a-" + "0123456789abcdef012"}) {
            String text = unit.repeat(100_000 / unit.length());
            within(Duration.ofSeconds(1), "signkey texts of " + text.length() + " characters, unit " + unit,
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
                "gh" + "p_abc.", "pwd ", "Bearer ", " ", "\u200B", "a\u200B", "\u200B/", "\uFF41", "\u200B\uFF0F", "\uDB40\uDC41", "\uDB40", "\u4E2D")) {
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
