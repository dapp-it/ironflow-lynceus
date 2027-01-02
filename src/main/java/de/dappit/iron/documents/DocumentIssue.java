// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

import java.util.Objects;

/**
 * One finding on a document: what (a code), where (an RFC 6901 pointer into the document), a sentence for the person who edits the
 * document, which quotes configuration (ids, kinds, paths) and never a value the document does not own, and the rule that made the
 * finding: for a program, which reads the rule here and never in the sentence. The secret-shape check names a rule of
 * {@link SecretShapes#RULE_IDS}, or {@link SecretShapes#UNREADABLE}, {@link SecretShapes#TOO_MANY} or {@link SecretShapes#TOO_DEEP}
 * under the code {@link SecretShapes#UNJUDGED}. A check beside it that has no rules leaves the rule out.
 */
public record DocumentIssue(String code, String path, String message, String rule) {

    /** A finding has a code and a place: a null for either is refused with a sentence that names it. */
    public DocumentIssue {
        Objects.requireNonNull(code, "code: a finding has a code, never null");
        Objects.requireNonNull(path, "path: a finding has a place, a pointer into the document (\"\" is the root), never null");
    }

    /** A finding of a check that names no rule. */
    public DocumentIssue(String code, String path, String message) {
        this(code, path, message, null);
    }

    /**
     * The finding on one line: a control sign, a line or paragraph separator, a direction or other format sign in a member's name stands as its number, and so does half of
     * a pair of surrogates alone. A sign beyond the first 65536 characters is one sign: a backslash, a u and its number in braces. A backslash
     * stands twice, so the line says whether a name held a sign or the letters of its number. {@link #path()} keeps each as it is. The line
     * is for a person: a name may hold a comma, an equals sign or a bracket, so a program reads the components and never this line.
     */
    @Override
    public String toString() {
        return "DocumentIssue[code=" + oneLine(code) + ", path=" + oneLine(path) + ", message=" + oneLine(message) + ", rule=" + oneLine(rule) + "]";
    }

    private static String oneLine(String text) {
        if (text == null) {
            return "null";
        }
        StringBuilder line = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i += Character.charCount(text.codePointAt(i))) {
            int c = text.codePointAt(i);
            if (c == '\\') {
                line.append("\\\\");
                continue;
            }
            switch (Character.getType(c)) {
                case Character.CONTROL, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR, Character.FORMAT, Character.SURROGATE ->
                    line.append(String.format(c > 0xFFFF ? "\\u{%x}" : "\\u%04x", c));
                default -> line.appendCodePoint(c);
            }
        }
        return line.toString();
    }
}
