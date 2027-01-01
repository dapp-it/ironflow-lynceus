// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

/**
 * One finding on a document: what (a code), where (an RFC 6901 pointer into the document), and
 * a sentence for the person who edits the document, which quotes configuration (ids, kinds, paths) and never a value the document does not
 * own.
 */
public record DocumentIssue(String code, String path, String message) {

    /** The finding on one line: a control, separator or direction sign in a member's name stands as its number; {@link #path()} keeps it as it is. */
    @Override
    public String toString() {
        return "DocumentIssue[code=" + oneLine(code) + ", path=" + oneLine(path) + ", message=" + oneLine(message) + "]";
    }

    private static String oneLine(String text) {
        if (text == null) {
            return "null";
        }
        StringBuilder line = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (Character.getType(c)) {
                case Character.CONTROL, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR, Character.FORMAT ->
                    line.append(String.format("\\u%04x", (int) c));
                default -> line.append(c);
            }
        }
        return line.toString();
    }
}
