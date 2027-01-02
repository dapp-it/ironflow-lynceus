// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

/**
 * One finding on a document: what (a code), where (an RFC 6901 pointer into the document), and
 * a sentence for the person who edits the document, which quotes configuration (ids, kinds, paths) and never a value the document does not
 * own.
 */
public record DocumentIssue(String code, String path, String message) {

    /**
     * The finding on one line: a control, separator, direction or other format sign in a member's name stands as its number, and so does half of
     * a pair of surrogates alone. A sign beyond the first 65536 characters is one sign: a backslash, a u and its number in braces. A backslash
     * stands twice, so the line says whether a name held a sign or the letters of its number. {@link #path()} keeps each as it is.
     */
    @Override
    public String toString() {
        return "DocumentIssue[code=" + oneLine(code) + ", path=" + oneLine(path) + ", message=" + oneLine(message) + "]";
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
