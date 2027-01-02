// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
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
 * spelled out. A run of words of a closed list after a scheme's name is prose, and a value that is one reference, empty quotes or a mask of one sign is no password
 * ({@code wordsOfProse}, {@code REFERENCE}). The {@code jwt} and {@code url-userinfo} rules are linear scans ({@code jwt()}, {@code urlUserinfo()}), not regexes:
 * both regexes backtrack from every start of a long run (33 K characters of {@code eyJ} took 1.1 s, four times as long per
 * doubling), and a scan nothing interrupts pins the thread of whoever scans a hostile document text. Their verdicts are the
 * regexes', pinned by the vectors and by SecretShapesLinearTest.
 */
public final class SecretShapes {

    public static final String CODE = "DOC_SECRET_SHAPE";
    /**
     * The code of what no rule judged: a node that is no JSON value ({@link #UNREADABLE}), no document at all, what lies deeper than the walk
     * reads ({@link #TOO_DEEP}), and the rest of a document whose list of findings is full ({@link #TOO_MANY}). Never clean. The rule of
     * such a finding says which of the three it is.
     */
    public static final String UNJUDGED = "DOC_UNJUDGED";
    public static final String HIGH_ENTROPY = "high-entropy";
    /** The rule of a node no rule reads as text; its finding has the code of a value the document rules cannot read. */
    public static final String UNREADABLE = "unreadable";
    /** The rule of the last finding of a list that is full: the rest of the document was not judged. */
    public static final String TOO_MANY = "too-many";
    /** The rule of a finding at the deepest level the walk reads: what lies below it was not judged. */
    public static final String TOO_DEEP = "too-deep";
    static final int MIN_RUN = 32;
    static final double HEX_FLOOR = 3.0;
    static final double BASE64_FLOOR = 4.0;
    /** The floors of {@link #MIN_RUN} characters in a row ({@code highEntropyWindow}): one drawn key in a hundred lies below, and names in mixed case do. */
    static final double WINDOW_FLOOR = 4.2;
    /** The floor of {@link #MIN_RUN} characters in a row that are letters of one case and digits: base32 and base36, in capitals or in small letters. */
    static final double ONE_CASE_FLOOR = 3.8;
    /** The fewest places in which {@link #MIN_RUN} small letters and digits in a row hold their digits: a word with a number has one or two. */
    static final int DIGIT_PLACES = 3;
    private static final int CROWD_UNIT = 1 << 20;
    /** n * log2(n) for n up to {@link #MIN_RUN}, in whole {@link #CROWD_UNIT}ths. */
    private static final long[] CROWDS = IntStream.rangeClosed(0, MIN_RUN)
            .mapToLong(n -> n < 2 ? 0 : Math.round(n * (Math.log(n) / Math.log(2)) * CROWD_UNIT)).toArray();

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

    /**
     * The spaces that are no space, tab or line break of ASCII, as code points and ranges of them: the list {@code spaces} of
     * secret-shape-vectors.json, in its order. They are Unicode's space and line separators (the no-break space, the ideographic space, which is
     * the full-width form of the space), the vertical tab, the form feed, the next line, and the blank braille pattern. A person sees a gap, so
     * each is read as a space and never dropped.
     */
    static final List<String> SPACES = List.of(
            "000B-000C", "0085", "00A0", "1680", "2000-200A", "2028-2029", "202F", "205F", "2800", "3000");

    private static final List<Rule> RULES = List.of(
            Rule.of("pem-private-key", Pattern.compile("-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")),
            new Rule("jwt", SecretShapes::jwt),
            Rule.of("token-prefix", Pattern.compile(String.join("|", TOKEN_PREFIXES))),
            new Rule("url-userinfo", SecretShapes::urlUserinfo),
            new Rule("auth-header", SecretShapes::authHeader),
            new Rule("connection-password", SecretShapes::connectionPassword));

    /** Every rule id, in the order they are tried. */
    public static final List<String> RULE_IDS;

    static {
        List<String> ids = new ArrayList<>(RULES.stream().map(Rule::id).toList());
        ids.add(HIGH_ENTROPY);
        RULE_IDS = List.copyOf(ids);
    }

    /** A scheme's name, after the header's name (group 1) or Bearer and Basic alone, blanks, and the run of its credentials (group 2). */
    private static final Pattern AUTH_HEADER = Pattern.compile(
            "(?:[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn][\"']?[ \\t]*[:=][ \\t]*[\"']?([A-Za-z][A-Za-z0-9_-]*)"
            + "|[Bb][Ee][Aa][Rr][Ee][Rr]|[Bb][Aa][Ss][Ii][Cc])[ \\t]+([A-Za-z0-9._~+/-]{8,})");
    /** The word of a password, its equals sign and the blanks around it: the value begins where the match ends. */
    private static final Pattern PASSWORD_IS = Pattern.compile(
            "(?:[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Pp][Aa][Ss][Ss][Ww][Dd]|[Pp][Ww][Dd])[ \\t]*=[ \\t]*");
    /**
     * One reference at the start of a value: {@code ${name}} or {@code {{ name }}}. A name is letters, digits, dots, low
     * lines and hyphens: a default ({@code ${NAME:-default}}) is no name.
     */
    private static final Pattern REFERENCE = Pattern.compile("\\$\\{[A-Za-z0-9_.-]+\\}|\\{\\{[ \\t]*[A-Za-z0-9_.-]+[ \\t]*\\}\\}");
    /**
     * The words that are prose after a scheme's name: the list {@code proseWords} of secret-shape-vectors.json, in its order, in small
     * letters. A word that the list does not hold is credentials, so letters that were drawn are never taken for a word.
     */
    static final List<String> PROSE_WORDS = List.of(
            "access", "account", "accounts", "and", "auth", "authentication", "authorisation", "authorization", "bonds", "certificate",
            "certificates", "challenge", "concepts", "configuration", "configured", "credentials", "documentation", "example", "examples",
            "features", "for", "format", "functionality", "header", "headers", "http", "information", "instructions", "instrument", "instruments",
            "knowledge", "of", "operations", "overview", "page", "pre", "principles", "realm", "required", "requirements", "scheme", "schemes",
            "securities", "security", "services", "settings", "setup", "shares", "structure", "support", "token", "tokens", "understanding", "usage",
            "validation");
    private static final Set<String> PROSE = Set.copyOf(PROSE_WORDS);
    /** The longest word of {@link #PROSE_WORDS}: a longer run of letters is none of them. */
    private static final int PROSE_LETTERS = PROSE_WORDS.stream().mapToInt(String::length).max().orElse(0);
    private static final Pattern UNSEEN = Pattern.compile(codePoints(UNSEEN_SIGNS) + "+");
    private static final Pattern SPACE = Pattern.compile(codePoints(SPACES));
    private static final Pattern RUN = Pattern.compile("[A-Za-z0-9+/_-]{" + MIN_RUN + ",}");
    private static final Pattern HEX = Pattern.compile("[0-9A-Fa-f]+");
    /** A trace context of the W3C (version, trace id, parent id, flags): a public id of one fixed form, no key after a word. */
    private static final Pattern TRACE_CONTEXT = Pattern.compile("[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}");

    private SecretShapes() {
    }

    /** The character class of a list of code points and ranges of them. */
    private static String codePoints(List<String> listed) {
        return listed.stream().map(one -> "\\x{" + one.replace("-", "}-\\x{") + "}").collect(Collectors.joining("", "[", "]"));
    }

    /** The first rule {@code text} is shaped like, or null. The text itself is never null: a {@link NullPointerException} says so. */
    public static String rule(String text) {
        Objects.requireNonNull(text, "text: SecretShapes.rule reads a text, and null is none; SecretShapes.issues takes a document that may be null");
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
        if (text.chars().allMatch(c -> c >= ' ' && c <= '~' || c == '\t' || c == '\n' || c == '\r')) {
            return List.of(text);
        }
        String seen = UNSEEN.matcher(text).replaceAll("");
        return Stream.of(text, seen, asAscii(text), asAscii(seen)).distinct().toList();
    }

    private static String asAscii(String text) {
        char[] ascii = SPACE.matcher(text).replaceAll(" ").toCharArray();
        for (int i = 0; i < ascii.length; i++) {
            if (ascii[i] >= '\uFF01' && ascii[i] <= '\uFF5E') {
                ascii[i] -= '\uFF01' - '!';
            }
        }
        return new String(ascii);
    }

    /**
     * Every member name and string value shaped like a secret, in document order; one finding per member, so two members of one object whose
     * names are shaped like a secret are two equal findings at that object. The list cannot be changed. The walk is {@link DocumentWalk}'s.
     */
    public static List<DocumentIssue> issues(JsonNode document) {
        if (document == null) {
            return Collections.unmodifiableList(Arrays.asList(new DocumentIssue(UNJUDGED, "", unreadableMessage(), UNREADABLE)));
        }
        return Collections.unmodifiableList(DocumentWalk.issues(document, SecretShapes::judge));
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
            return DocumentWalk.Judgement.stop(new DocumentIssue(CODE, holder, message(named), named));
        }
        return switch (value.getNodeType()) {
            case STRING -> {
                String hit = rule(value.asString());
                yield DocumentWalk.Judgement.of(hit == null ? null : new DocumentIssue(CODE, JsonPointers.of(path), message(hit), hit));
            }
            case NULL, BOOLEAN, NUMBER, ARRAY, OBJECT -> DocumentWalk.Judgement.NOTHING;
            default -> DocumentWalk.Judgement.of(new DocumentIssue(DocumentWalk.UNJUDGED, JsonPointers.of(path),
                    unreadableMessage(), UNREADABLE));
        };
    }

    /** The sentence of a node no rule reads as text: refused, never clean, and never the value. */
    public static String unreadableMessage() {
        return "a value the secret-shape rules cannot read (" + UNREADABLE + "): a document holds text, numbers, booleans and "
                + "null, so it is refused as if it held a secret";
    }

    /**
     * The {@code jwt} rule, {@code eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.} and then a signature of four characters or more, or none at
     * all (an unsecured token, RFC 7519 section 6: its third run is empty), found anywhere, in time linear
     * in the text: the regex is quadratic on a long run of {@code eyJ} (every start reads the whole run, finds no
     * {@code .} and gives the run back one character at a time), and a scan nothing interrupts must not be. A
     * {@code .} is no run character, so the first run of a match can only be the whole run after {@code eyJ}, which
     * must be four or more characters and be followed by a {@code .}; the second likewise; the third is read to its end
     * and has four characters or more, or none. Every other {@code eyJ} inside the same first run has the same end and a shorter run, so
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
            if (secondEnd - second >= 4 && secondEnd < text.length() && text.charAt(secondEnd) == '.') {
                int third = runEnd(text, secondEnd + 1) - (secondEnd + 1);
                if (third >= 4 || third == 0) {
                    return true;
                }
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

    /**
     * The {@code auth-header} rule: the credentials of an {@code Authorization} header. After the header's name and a colon or an equals sign
     * any scheme is read; without the name, Bearer and Basic are. The credentials are a run of eight characters or more after blanks or tabs.
     * After the header's name and Bearer or Basic the run is credentials, whatever it holds. After another scheme, and after Bearer or Basic
     * without the header's name, a run of words of {@link #PROSE_WORDS} is prose, not credentials ({@code wordsOfProse}); the search goes on one
     * character after the start of such a match, so credentials behind prose are found. A run is read by two starts at most (the header's
     * name, and the scheme in it), so the time is linear in the text.
     */
    private static boolean authHeader(String text) {
        Matcher header = AUTH_HEADER.matcher(text);
        for (int from = 0; from <= text.length() && header.find(from); from = header.start() + 1) {
            String scheme = header.group(1);
            if (scheme != null && (scheme.equalsIgnoreCase("Bearer") || scheme.equalsIgnoreCase("Basic"))
                    || !wordsOfProse(text, header.start(2), header.end(2))) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether the run from {@code start} to {@code end} is words of prose: without the full stops at its end, it is words joined by hyphens,
     * each a word of {@link #PROSE_WORDS} written in small letters, in capitals, or with one capital first.
     */
    private static boolean wordsOfProse(String text, int start, int end) {
        while (end > start && text.charAt(end - 1) == '.') {
            end--;
        }
        int word = start;
        int capitals = 0;
        for (int i = start; i <= end; i++) {
            char c = i < end ? text.charAt(i) : '-';
            if (c == '-') {
                int letters = i - word;
                if (letters == 0 || capitals != 0 && capitals != letters && !(capitals == 1 && text.charAt(word) <= 'Z')
                        || !PROSE.contains(small(text.substring(word, i)))) {
                    return false;
                }
                word = i + 1;
                capitals = 0;
            } else if (!isAsciiLetter(c) || i - word >= PROSE_LETTERS) {
                return false;
            } else {
                capitals += c <= 'Z' ? 1 : 0;
            }
        }
        return true;
    }

    /** Letters of ASCII in small letters. */
    private static String small(String letters) {
        char[] small = letters.toCharArray();
        for (int i = 0; i < small.length; i++) {
            small[i] = small[i] <= 'Z' ? (char) (small[i] + ('a' - 'A')) : small[i];
        }
        return new String(small);
    }

    /**
     * The {@code connection-password} rule: the word password, passwd or pwd in any case, an equals sign with blanks or tabs around it, and a
     * value. A value goes to a semicolon, an ampersand, a blank, a tab or a line break. A quote in it opens a stretch that goes to the same
     * quote, over blanks, tabs, line breaks, semicolons and ampersands, and the value goes on from there; a quote behind a backslash closes
     * nothing, and a quote directly after a reference closes the text around it. Two values are none:
     * <ul>
     * <li>one reference ({@link #REFERENCE}), in quotes or not, and after it nothing but what closes the text around it: a quote, a closing
     * bracket or brace. A letter, a digit or another sign after the reference, a comma too, makes it a value;</li>
     * <li>quotes and one sign, as often as it stands: empty quotes, a second equals sign, a question mark, a mask of stars. Signs that differ
     * are a value.</li>
     * </ul>
     * A value is read to its first character that makes it one, and no word of the rule stands among signs, blanks and line breaks, so the
     * time is linear in the text.
     */
    private static boolean connectionPassword(String text) {
        Matcher word = PASSWORD_IS.matcher(text);
        Matcher reference = REFERENCE.matcher(text);
        while (word.find()) {
            int at = word.end();
            char quote = at < text.length() && isQuote(text.charAt(at)) ? text.charAt(at) : 0;
            boolean open = quote != 0;
            int from = open ? at + 1 : at;
            boolean referred = reference.region(from, text.length()).lookingAt();
            char mask = 0;
            for (int i = referred ? reference.end() : from; i < text.length(); i++) {
                char c = text.charAt(i);
                if (!open && endsValue(c)) {
                    break;
                }
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    continue;
                }
                if (!isAsciiSign(c)) {
                    return true;
                }
                if (open && c == quote) {
                    open = false;
                    continue;
                }
                if (open && c == '\\' && i + 1 < text.length() && text.charAt(i + 1) == quote) {
                    i++;
                }
                if (referred) {
                    if ("\"'`)]}".indexOf(c) < 0) {
                        return true;
                    }
                } else if (isQuote(c)) {
                    if (!open) {
                        open = true;
                        quote = c;
                    }
                } else {
                    if (mask != 0 && c != mask) {
                        return true;
                    }
                    mask = c;
                }
            }
        }
        return false;
    }

    private static boolean isQuote(char c) {
        return c == '"' || c == '\'' || c == '`';
    }

    private static boolean endsValue(char c) {
        return c == ';' || c == '&' || c == ' ' || c == '\t' || c == '\r' || c == '\n';
    }

    /** A character of ASCII one sees that is no letter and no digit. */
    private static boolean isAsciiSign(char c) {
        return c >= '!' && c <= '/' || c >= ':' && c <= '@' || c >= '[' && c <= '`' || c >= '{' && c <= '~';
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
            if (highEntropy(run) || Stream.of(run.split("/")).anyMatch(piece -> piece.length() >= MIN_RUN
                    && (highEntropy(piece) || !TRACE_CONTEXT.matcher(piece).matches() && highEntropyWindow(piece)))) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether {@link #MIN_RUN} characters in a row of {@code run}, which holds no slash, are drawn like a key, wherever they stand in it: what comes before or after a
     * key in one run takes the whole run below the floor, never the key's own characters. One pass: a character that enters or leaves changes
     * the counts, and {@code crowd}, the sum of n * log2(n) over how often each character occurs, in whole numbers ({@link #CROWDS}), so every
     * runtime gets the same entropy. All of them hex: the floor of hex. All of them capitals and digits (upper-case base32 and base36), or all of
     * them small letters and digits: {@link #ONE_CASE_FLOOR}; words and a number are written in small letters, so there the digits stand in
     * {@link #DIGIT_PLACES} places or more (a place is digits in a row, as they stand in the run). Else small and capital letters and a digit,
     * above {@link #WINDOW_FLOOR}.
     */
    private static boolean highEntropyWindow(String run) {
        int[] counts = new int[128];
        int digits = 0;
        int capitals = 0;
        int small = 0;
        int hex = 0;
        int places = 0;
        long crowd = 0;
        for (int i = 0; i < run.length(); i++) {
            for (int step = i < MIN_RUN ? 1 : -1; step <= 1; step += 2) {
                int at = step > 0 ? i : i - MIN_RUN;
                char c = run.charAt(at);
                crowd -= CROWDS[counts[c]];
                counts[c] += step;
                crowd += CROWDS[counts[c]];
                digits += c >= '0' && c <= '9' ? step : 0;
                capitals += c >= 'A' && c <= 'Z' ? step : 0;
                small += c >= 'a' && c <= 'z' ? step : 0;
                hex += c >= '0' && c <= '9' || c >= 'A' && c <= 'F' || c >= 'a' && c <= 'f' ? step : 0;
                places += isDigit(c) && (at == 0 || !isDigit(run.charAt(at - 1))) ? step : 0;
            }
            if (i < MIN_RUN - 1 || digits == 0) {
                continue;
            }
            double entropy = 5 - crowd / (double) (MIN_RUN * CROWD_UNIT);
            int first = i - MIN_RUN + 1;
            boolean cut = first > 0 && isDigit(run.charAt(first)) && isDigit(run.charAt(first - 1));
            if (hex == MIN_RUN ? digits < MIN_RUN && entropy >= HEX_FLOOR
                    : capitals + digits == MIN_RUN ? entropy >= ONE_CASE_FLOOR
                    : small + digits == MIN_RUN ? places + (cut ? 1 : 0) >= DIGIT_PLACES && entropy >= ONE_CASE_FLOOR
                    : capitals > 0 && small > 0 && entropy >= WINDOW_FLOOR) {
                return true;
            }
        }
        return false;
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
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
