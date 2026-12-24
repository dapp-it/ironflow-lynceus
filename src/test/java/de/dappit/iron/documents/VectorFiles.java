// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Dapp-IT Solutions GmbH in der Gründung

package de.dappit.iron.documents;

import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * How a test reads a vector file: whole, from the test class path, as strict JSON. Public, because the test-jar carries it for the tests
 * of the libraries that build on this one.
 */
public final class VectorFiles {

    /** Strict JSON: a duplicate key and anything after the document are refused; integer and decimal literals stay apart. */
    public static final JsonMapper STRICT = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    private VectorFiles() {
    }

    /** The text of the resource {@code name} ({@code /vectors/<file>}) on the test class path; a missing one fails the test. */
    public static String resource(String name) {
        try (InputStream in = VectorFiles.class.getResourceAsStream(name)) {
            assertNotNull(in, name + " is on the test class path (src/test/resources" + name + ")");
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
