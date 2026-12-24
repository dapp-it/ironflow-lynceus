// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.JsonNode;

/**
 * The one walk over a document's places, which {@link SecretShapes} judges. Every place in document order: the root first, a member before what lies below it, each with its path of member names and array indices, which
 * {@link JsonPointers} turns into the RFC 6901 pointer a finding names. A judge says what it finds at a place and whether the walk
 * reads what lies below it. No Reactor and no I/O: a judgement is a pure function of the document.
 */
final class DocumentWalk {

    /** The code of a value no rule reads: not judged, so refused and never clean. */
    static final String UNJUDGED = "DOC_UNJUDGED";

    /** What a judge says of one place: the finding there, or none, and whether the walk reads what lies below the place. */
    record Judgement(DocumentIssue issue, boolean below) {

        /** No finding here; the walk goes on below. */
        static final Judgement NOTHING = new Judgement(null, true);

        /** {@code issue} at this place, and the walk goes on below it; a null issue is {@link #NOTHING}. */
        static Judgement of(DocumentIssue issue) {
            return issue == null ? NOTHING : new Judgement(issue, true);
        }

        /** {@code issue}, and nothing below this place is read: every pointer below it would carry what the issue is about. */
        static Judgement stop(DocumentIssue issue) {
            return new Judgement(issue, false);
        }
    }

    /** Judges one place: its path (read during the call only; the walk changes it afterwards) and its value. */
    @FunctionalInterface
    interface Judge {

        Judgement judge(List<Object> path, JsonNode value);
    }

    private DocumentWalk() {
    }

    /** Every finding of {@code judge} in {@code document}, in document order; a null document has none. */
    static List<DocumentIssue> issues(JsonNode document, Judge judge) {
        Walk walk = new Walk(judge);
        if (document != null) {
            walk.visit(document);
        }
        return walk.out;
    }

    /** The member name of the place at {@code path}, or null for an array element or the root. */
    static String name(List<Object> path) {
        return !path.isEmpty() && path.getLast() instanceof String name ? name : null;
    }

    private static final class Walk {

        private final List<Object> path = new ArrayList<>();
        private final List<DocumentIssue> out = new ArrayList<>();
        private final Judge judge;

        private Walk(Judge judge) {
            this.judge = judge;
        }

        private void visit(JsonNode node) {
            Judgement judgement = judge.judge(path, node);
            if (judgement.issue() != null) {
                out.add(judgement.issue());
            }
            if (!judgement.below()) {
                return;
            }
            if (node.isObject()) {
                for (Map.Entry<String, JsonNode> member : node.properties()) {
                    path.add(member.getKey());
                    visit(member.getValue());
                    path.removeLast();
                }
            } else if (node.isArray()) {
                for (int i = 0; i < node.size(); i++) {
                    path.add(i);
                    visit(node.get(i));
                    path.removeLast();
                }
            }
        }
    }
}
