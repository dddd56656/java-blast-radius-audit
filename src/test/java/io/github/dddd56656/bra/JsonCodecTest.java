package io.github.dddd56656.bra;

import io.github.dddd56656.bra.json.JsonException;
import io.github.dddd56656.bra.json.JsonParser;
import io.github.dddd56656.bra.json.JsonWriter;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JsonCodecTest {

    @Test
    @SuppressWarnings("unchecked")
    void parsesValidRfc8259TypesAndSurrogatePairs() {
        String raw = "{\"a\":1,\"b\":-2.5e1,\"c\":true,\"d\":false,\"e\":null,\"f\":[1,\"\\u4e2d\\u6587\",\"\\uD83D\\uDE80\"]}";
        Map<String, Object> obj = (Map<String, Object>) JsonParser.parse(raw);
        assertEquals(1L, obj.get("a"));
        assertEquals(-25.0, (Double) obj.get("b"), 1e-9);
        assertEquals(Boolean.TRUE, obj.get("c"));
        assertEquals(Boolean.FALSE, obj.get("d"));
        assertEquals(null, obj.get("e"));
        List<Object> arr = (List<Object>) obj.get("f");
        assertEquals("中文", arr.get(1));
        assertEquals("\uD83D\uDE80", arr.get(2));
    }

    @Test
    void rejectsDuplicateKeys() {
        assertThrows(JsonException.class, () -> JsonParser.parse("{\"a\":1,\"a\":2}"));
    }

    @Test
    void rejectsTrailingGarbage() {
        assertThrows(JsonException.class, () -> JsonParser.parse("{\"a\":1} trailing"));
    }

    @Test
    void rejectsLeadingZeros() {
        assertThrows(JsonException.class, () -> JsonParser.parse("{\"n\":01}"));
        assertThrows(JsonException.class, () -> JsonParser.parse("{\"n\":-01}"));
    }

    @Test
    void rejectsUnescapedControlChars() {
        assertThrows(JsonException.class, () -> JsonParser.parse("{\"s\":\"hello\nworld\"}"));
        assertThrows(JsonException.class, () -> JsonParser.parse("{\"s\":\"tab\there\"}"));
    }

    @Test
    void rejectsNonFiniteNumbers() {
        assertThrows(JsonException.class, () -> JsonParser.parse("NaN"));
        assertThrows(JsonException.class, () -> JsonParser.parse("Infinity"));
        assertThrows(JsonException.class, () -> JsonParser.parse("1e400"));
        assertThrows(JsonException.class, () -> JsonWriter.write(Double.NaN));
        assertThrows(JsonException.class, () -> JsonWriter.write(Double.POSITIVE_INFINITY));
    }

    @Test
    void rejectsExcessiveNestingDepth() {
        String deep = "[".repeat(JsonParser.MAX_DEPTH + 1) + "]".repeat(JsonParser.MAX_DEPTH + 1);
        assertThrows(JsonException.class, () -> JsonParser.parse(deep));
    }

    @Test
    void rejectsInvalidUtf8AndOversizeInput() {
        byte[] badUtf8 = new byte[]{(byte) 0x22, (byte) 0xFF, (byte) 0x22};
        assertThrows(JsonException.class, () -> JsonParser.parse(badUtf8));

        byte[] tooBig = new byte[JsonParser.MAX_BYTES + 1];
        Arrays.fill(tooBig, (byte) ' ');
        assertThrows(JsonException.class, () -> JsonParser.parse(tooBig));
    }

    @Test
    void rejectsUnpairedSurrogates() {
        assertThrows(JsonException.class, () -> JsonParser.parse("\"\\uD800\""));
        assertThrows(JsonException.class, () -> JsonParser.parse("\"\\uDC00\""));
    }

    @Test
    void emitsCanonicalSortedJsonAndEscapesControlChars() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("z", "quote\"slash\\\n");
        m.put("a", 42L);
        String canonical = JsonWriter.writeCanonical(m);
        assertEquals("{\"a\":42,\"z\":\"quote\\\"slash\\\\\\n\"}", canonical);
        Object reparsed = JsonParser.parse(canonical.getBytes(StandardCharsets.UTF_8));
        assertTrue(reparsed instanceof Map<?, ?>);
    }
}
