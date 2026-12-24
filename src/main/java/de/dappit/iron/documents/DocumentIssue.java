// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

/**
 * One finding on a document: what (a code), where (an RFC 6901 pointer into the document), and
 * a sentence for the person who edits the document, which quotes configuration (ids, kinds, paths) and never a value the document does not
 * own.
 */
public record DocumentIssue(String code, String path, String message) {
}
