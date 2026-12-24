// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import tools.jackson.databind.JsonNode;

/**
 * The secret-shape check of a document: CLOSED rules, pinned by secret-shape-vectors.json (a test resource of this library, which its
 * test-jar carries), so that the same rules in another language are held to the same verdicts by the same file. A configuration
 * document holds references, never secrets: every member NAME and every string VALUE (an expression is a string, so its literals are
 * covered) shaped like a credential is a {@link #CODE} finding naming an RFC 6901 pointer ({@link JsonPointers}) and the rule id,
 * never the value: a value's own pointer; for a member NAME, the pointer of the object that holds it, and nothing below that member
 * is read. A node that is no JSON text, number, boolean, null, array or object is a finding of its own ({@link #UNREADABLE}), never
 * clean. A false positive is fixed by rewording: there is no override. The rules, in the order they are tried: {@link #RULE_IDS}. Every rule
 * reads a text as it is written, without the signs nobody sees, and with its full-width forms as ASCII ({@code readings()}), so a zero-width
 * space inside a token hides it from none of them. No
 * {@code \s} and no case-insensitive flag anywhere: regular-expression engines disagree on both beyond ASCII, so every class is
 * spelled out. The {@code jwt} and {@code url-userinfo} rules are linear scans ({@code jwt()}, {@code urlUserinfo()}), not regexes:
 * both regexes backtrack from every start of a long run (33 K characters of {@code eyJ} took 1.1 s, four times as long per
 * doubling), and a scan nothing interrupts pins the thread of whoever scans a hostile document text. Their verdicts are the
 * regexes', pinned by the vectors and by SecretShapesLinearTest.
 */
public final class SecretShapes {

    public static final String CODE = "DOC_SECRET_SHAPE";
    public static final String HIGH_ENTROPY = "high-entropy";
    /** The rule of a node no rule reads as text; its finding has the code of a value the document rules cannot read. */
    public static final String UNREADABLE = "unreadable";
    static final int MIN_RUN = 32;
    static final double HEX_FLOOR = 3.0;
    static final double BASE64_FLOOR = 4.0;

    private record Rule(String id, Predicate<String> matches) {

        static Rule of(String id, Pattern pattern) {
            return new Rule(id, text -> pattern.matcher(text).find());
        }
    }

    /**
     * The token families of the rule {@code token-prefix}: the list {@code tokenPrefixes} of secret-shape-vectors.json, in its order. The
     * same rules in another language hold the same list; a family starts in the vectors.
     */
    static final List<String> TOKEN_PREFIXES = List.of(
            "(?:AKIA|ASIA)[0-9A-Z]{16}",
            "gh[pousr]_[A-Za-z0-9]{30,}",
            "github_pat_[A-Za-z0-9_]{22,}",
            "xox[abprs]-[A-Za-z0-9-]+",
            "xox[a-z][-.][A-Za-z0-9-]{10,}",
            "AIza[A-Za-z0-9_-]{35}",
            "gl(?:pat|ptt|dt|rt|cbt|ft|imt|agent|soat|oas)-[A-Za-z0-9_-]{20,}",
            "npm_[A-Za-z0-9]{36}",
            "hv[sbr]\\.(?=[a-z_-]*[A-Z0-9])(?![A-Za-z0-9_-]*[Ee]xample)[A-Za-z0-9_-]{24,}",
            "(?:sk|rk)_live_[A-Za-z0-9]{16,}",
            "signkey-[a-z]+-[0-9a-f]{20,}");

    /**
     * The signs nobody sees, as code points and ranges of them: the list {@code unseenSigns} of secret-shape-vectors.json, in its order.
     * They are Unicode's default-ignorable code points (the zero-width spaces and joiners, the soft hyphen, the marks of direction, the
     * fillers, the variation selectors, the tags), the marks of an interlinear annotation, and the control characters but the tab and
     * the line breaks. The list is written out, so every runtime drops the same signs whatever version of Unicode it carries.
     */
    static final List<String> UNSEEN_SIGNS = List.of(
            "0000-0008", "000E-001F", "007F-0084", "0086-009F", "00AD", "034F", "061C", "115F-1160", "17B4-17B5", "180B-180F",
            "200B-200F", "202A-202E", "2060-206F", "3164", "FE00-FE0F", "FEFF", "FFA0", "FFF0-FFFB", "1BCA0-1BCA3", "1D173-1D17A",
            "E0000-E0FFF");

    private static final List<Rule> RULES = List.of(
            Rule.of("pem-private-key", Pattern.compile("-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
            new Rule("jwt", SecretShapes::jwt),
            Rule.of("token-prefix", Pattern.compile(String.join("|", TOKEN_PREFIXES))),
            new Rule("url-userinfo", SecretShapes::urlUserinfo),
            Rule.of("auth-header", Pattern.compile(
                    "([Bb][Ee][Aa][Rr][Ee][Rr]|[Bb][Aa][Ss][Ii][Cc]) +[A-Za-z0-9._~+/-]{8,}")),
            Rule.of("connection-password", Pattern.compile(
                    "(^|[;&? \\t\\r\\n])([Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Pp][Ww][Dd])"
                    + "[ \\t]*=[ \\t]*[^;& \\t\\r\\n]")));

    /** Every rule id, in the order they are tried. */
    public static final List<String> RULE_IDS;

    static {
        List<String> ids = new ArrayList<>(RULES.stream().map(Rule::id).toList());
        ids.add(HIGH_ENTROPY);
        RULE_IDS = List.copyOf(ids);
    }

    private static final Pattern UNSEEN = Pattern.compile(UNSEEN_SIGNS.stream()
            .map(signs -> "\\x{" + signs.replace("-", "}-\\x{") + "}").collect(Collectors.joining("", "[", "]+")));
    private static final Pattern RUN = Pattern.compile("[A-Za-z0-9+/_-]{" + MIN_RUN + ",}");
    private static final Pattern HEX = Pattern.compile("[0-9A-Fa-f]+");

    private SecretShapes() {
    }

    /** The first rule {@code text} is shaped like, or null. */
    public static String rule(String text) {
        List<String> readings = readings(text);
        for (Rule rule : RULES) {
            if (readings.stream().anyMatch(rule.matches())) {
                return rule.id();
            }
        }
        return readings.stream().anyMatch(SecretShapes::highEntropyRun) ? HIGH_ENTROPY : null;
    }

    /**
     * The ways every rule reads {@code text}: as it is written, where an unseen sign parts two words; without the {@link #UNSEEN_SIGNS}, as
     * a person sees it; and each of the two with every full-width form as its ASCII character ({@code fullWidthForms} of
     * secret-shape-vectors.json). A finding in one of them is a finding, so a sign or a form never hides what is found without it. Each is
     * one pass, and a text without signs and forms has one reading. No Unicode normalization: runtimes carry different versions of its tables.
     */
    static List<String> readings(String text) {
        if (text.chars().allMatch(c -> c >= ' ' && c <= '~' || c >= '\t' && c <= '\r')) {
            return List.of(text);
        }
        String seen = UNSEEN.matcher(text).replaceAll("");
        return Stream.of(text, seen, fullWidthAsAscii(text), fullWidthAsAscii(seen)).distinct().toList();
    }

    private static String fullWidthAsAscii(String text) {
        char[] ascii = text.toCharArray();
        for (int i = 0; i < ascii.length; i++) {
            if (ascii[i] >= '\uFF01' && ascii[i] <= '\uFF5E') {
                ascii[i] -= '\uFF01' - '!';
            }
        }
        return new String(ascii);
    }

    /**
     * Every member name and string value shaped like a secret, in document order; one finding per member. The walk is
     * {@link DocumentWalk}'s.
     */
    public static List<DocumentIssue> issues(JsonNode document) {
        return DocumentWalk.issues(document, SecretShapes::judge);
    }

    /** The sentence of a finding: the rule, never the value. */
    public static String message(String rule) {
        return "a value shaped like a secret (" + rule + "): reword it — a secret belongs in a secret store: "
                + "write its reference here";
    }

    /**
     * A member: its name, found at the object that holds it with nothing below it read; then its value. An array element
     * or the root: its value. A string by the rules; a node of no JSON type, {@link #UNREADABLE}.
     */
    private static DocumentWalk.Judgement judge(List<Object> path, JsonNode value) {
        String name = DocumentWalk.name(path);
        String named = name == null ? null : rule(name);
        if (named != null) {
            String holder = JsonPointers.of(path.subList(0, path.size() - 1));
            return DocumentWalk.Judgement.stop(new DocumentIssue(CODE, holder, message(named)));
        }
        return switch (value.getNodeType()) {
            case STRING -> {
                String hit = rule(value.asString());
                yield DocumentWalk.Judgement.of(hit == null ? null : new DocumentIssue(CODE, JsonPointers.of(path), message(hit)));
            }
            case NULL, BOOLEAN, NUMBER, ARRAY, OBJECT -> DocumentWalk.Judgement.NOTHING;
            default -> DocumentWalk.Judgement.of(new DocumentIssue(DocumentWalk.UNJUDGED, JsonPointers.of(path),
                    unreadableMessage()));
        };
    }

    /** The sentence of a node no rule reads as text: refused, never clean, and never the value. */
    public static String unreadableMessage() {
        return "a value the secret-shape rules cannot read (" + UNREADABLE + "): a document holds text, numbers, booleans and "
                + "null, so it is refused as if it held a secret";
    }

    /**
     * The {@code jwt} rule, {@code eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}} found anywhere, in time linear
     * in the text: the regex is quadratic on a long run of {@code eyJ} (every start reads the whole run, finds no
     * {@code .} and gives the run back one character at a time), and a scan nothing interrupts must not be. A
     * {@code .} is no run character, so the first run of a match can only be the whole run after {@code eyJ}, which
     * must be four or more characters and be followed by a {@code .}; the second likewise; the third needs four run
     * characters and no more. Every other {@code eyJ} inside the same first run has the same end and a shorter run, so
     * a start that fails is followed by the search from that end: no character is read as a first run twice, and the
     * second run of one start is read again at most once, as the first run of a later one.
     */
    private static boolean jwt(String text) {
        int from = 0;
        for (int at = text.indexOf("eyJ"); at >= 0; at = text.indexOf("eyJ", from)) {
            int first = at + 3;
            from = runEnd(text, first);
            if (from - first < 4 || from >= text.length() || text.charAt(from) != '.') {
                continue;
            }
            int second = from + 1;
            int secondEnd = runEnd(text, second);
            if (secondEnd - second >= 4 && secondEnd < text.length() && text.charAt(secondEnd) == '.'
                    && runEnd(text, secondEnd + 1) - (secondEnd + 1) >= 4) {
                return true;
            }
        }
        return false;
    }

    /** The end of the run of {@code [A-Za-z0-9_-]} that starts at {@code from}: the index of the first character that is none of them, or the length. */
    private static int runEnd(String text, int from) {
        int end = from;
        while (end < text.length() && isJwtCharacter(text.charAt(end))) {
            end++;
        }
        return end;
    }

    private static boolean isJwtCharacter(char c) {
        return isAsciiLetter(c) || c >= '0' && c <= '9' || c == '_' || c == '-';
    }

    /**
     * The {@code url-userinfo} rule, {@code [A-Za-z][A-Za-z0-9+.-]*://[^/ \t\r\n?#@]+@} found anywhere, in time linear in
     * the text: the regex is quadratic on a long run of scheme characters (every start of the run is tried and each
     * reads to the end of it), and a scan nothing interrupts must not be. Each {@code ://} is the one place a match can
     * have its middle: the scheme is the run of scheme characters just before it and needs one letter; the userinfo
     * is the run after it up to a character it excludes, one or more, and must end at an {@code @}. Both runs stop at
     * the next {@code /} (a scheme character and a userinfo character are neither), so no character is read for more
     * than two separators.
     */
    private static boolean urlUserinfo(String text) {
        for (int at = text.indexOf("://"); at >= 0; at = text.indexOf("://", at + 1)) {
            boolean letter = false;
            for (int i = at - 1; i >= 0 && isSchemeCharacter(text.charAt(i)) && !letter; i--) {
                letter = isAsciiLetter(text.charAt(i));
            }
            if (!letter) {
                continue;
            }
            int end = at + 3;
            while (end < text.length() && isUserinfoCharacter(text.charAt(end))) {
                end++;
            }
            if (end > at + 3 && end < text.length() && text.charAt(end) == '@') {
                return true;
            }
        }
        return false;
    }

    private static boolean isAsciiLetter(char c) {
        return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z';
    }

    private static boolean isSchemeCharacter(char c) {
        return isAsciiLetter(c) || c >= '0' && c <= '9' || c == '+' || c == '.' || c == '-';
    }

    /** Anything but the characters that end a userinfo: {@code / space tab CR LF ? # @}. */
    private static boolean isUserinfoCharacter(char c) {
        return c != '/' && c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != '?' && c != '#' && c != '@';
    }

    /**
     * A run of {@link #MIN_RUN} characters or more above the floor. A slash belongs to a run and may belong to a key, so the whole run is
     * judged, and so is each piece between two slashes: a long path before a key takes the whole run below the floor.
     */
    private static boolean highEntropyRun(String text) {
        Matcher runs = RUN.matcher(text);
        while (runs.find()) {
            String run = runs.group();
            if (Stream.concat(Stream.of(run), Stream.of(run.split("/"))).distinct()
                    .anyMatch(piece -> piece.length() >= MIN_RUN && highEntropy(piece))) {
                return true;
            }
        }
        return false;
    }

    private static boolean highEntropy(String run) {
        boolean digit = run.chars().anyMatch(c -> c >= '0' && c <= '9');
        if (HEX.matcher(run).matches()) {
            return digit && run.chars().anyMatch(Character::isLetter) && entropy(run) >= HEX_FLOOR;
        }
        return digit && run.chars().anyMatch(c -> c >= 'A' && c <= 'Z')
                && run.chars().anyMatch(c -> c >= 'a' && c <= 'z') && entropy(run) >= BASE64_FLOOR;
    }

    /** Shannon entropy in bits per character. */
    static double entropy(String text) {
        Map<Integer, Integer> counts = new HashMap<>();
        text.chars().forEach(c -> counts.merge(c, 1, Integer::sum));
        double bits = 0;
        for (int n : counts.values()) {
            double p = (double) n / text.length();
            bits -= p * (Math.log(p) / Math.log(2));
        }
        return bits;
    }
}
