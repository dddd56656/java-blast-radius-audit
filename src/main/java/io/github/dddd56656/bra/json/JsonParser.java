package io.github.dddd56656.bra.json;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Strict, bounded RFC 8259 JSON parser.
 * Rejects invalid UTF-8, duplicate object keys, trailing garbage, leading zeros, unescaped control
 * chars, non-finite numbers, nesting depth &gt; 64, and UTF-8 payloads larger than 8 MiB.
 */
public final class JsonParser {
    public static final int MAX_BYTES = 8 * 1024 * 1024;
    public static final int MAX_DEPTH = 64;

    private final String input;
    private final int length;
    private int pos;

    private JsonParser(String input) {
        this.input = input;
        this.length = input.length();
        this.pos = 0;
    }

    public static Object parse(byte[] utf8Bytes) {
        if (utf8Bytes == null) {
            throw new JsonException("JSON input bytes must not be null");
        }
        if (utf8Bytes.length > MAX_BYTES) {
            throw new JsonException("JSON input exceeds max size of " + MAX_BYTES + " bytes");
        }
        final String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(utf8Bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            throw new JsonException("Invalid UTF-8 byte sequence in JSON input", e);
        }
        return parse(text);
    }

    public static Object parse(String text) {
        if (text == null) {
            throw new JsonException("JSON input string must not be null");
        }
        byte[] encoded = text.getBytes(StandardCharsets.UTF_8);
        if (encoded.length > MAX_BYTES) {
            throw new JsonException("JSON input exceeds max size of " + MAX_BYTES + " bytes");
        }
        JsonParser parser = new JsonParser(text);
        parser.skipWhitespace();
        if (parser.pos >= parser.length) {
            throw new JsonException("Empty JSON input");
        }
        Object value = parser.parseValue(0);
        parser.skipWhitespace();
        if (parser.pos != parser.length) {
            throw new JsonException("Unexpected trailing character at position " + parser.pos);
        }
        return value;
    }

    private Object parseValue(int depth) {
        if (depth > MAX_DEPTH) {
            throw new JsonException("JSON nesting depth exceeds maximum of " + MAX_DEPTH);
        }
        skipWhitespace();
        if (pos >= length) {
            throw new JsonException("Unexpected end of JSON input at position " + pos);
        }
        char c = input.charAt(pos);
        return switch (c) {
            case '{' -> parseObject(depth + 1);
            case '[' -> parseArray(depth + 1);
            case '"' -> parseString();
            case 't' -> parseLiteral("true", Boolean.TRUE);
            case 'f' -> parseLiteral("false", Boolean.FALSE);
            case 'n' -> parseLiteral("null", null);
            default -> {
                if (c == '-' || (c >= '0' && c <= '9')) {
                    yield parseNumber();
                }
                throw new JsonException("Unexpected character '" + safeChar(c) + "' at position " + pos);
            }
        };
    }

    private Map<String, Object> parseObject(int depth) {
        if (depth > MAX_DEPTH) {
            throw new JsonException("JSON nesting depth exceeds maximum of " + MAX_DEPTH);
        }
        pos++; // '{'
        skipWhitespace();
        Map<String, Object> map = new LinkedHashMap<>();
        if (pos < length && input.charAt(pos) == '}') {
            pos++;
            return Collections.unmodifiableMap(map);
        }
        while (true) {
            skipWhitespace();
            if (pos >= length || input.charAt(pos) != '"') {
                throw new JsonException("Expected object key string at position " + pos);
            }
            String key = parseString();
            if (map.containsKey(key)) {
                throw new JsonException("Duplicate object key: " + key);
            }
            skipWhitespace();
            if (pos >= length || input.charAt(pos) != ':') {
                throw new JsonException("Expected ':' after object key at position " + pos);
            }
            pos++;
            Object value = parseValue(depth);
            map.put(key, value);
            skipWhitespace();
            if (pos >= length) {
                throw new JsonException("Unterminated JSON object");
            }
            char next = input.charAt(pos);
            if (next == '}') {
                pos++;
                return Collections.unmodifiableMap(map);
            }
            if (next != ',') {
                throw new JsonException("Expected ',' or '}' in object at position " + pos);
            }
            pos++;
        }
    }

    private List<Object> parseArray(int depth) {
        if (depth > MAX_DEPTH) {
            throw new JsonException("JSON nesting depth exceeds maximum of " + MAX_DEPTH);
        }
        pos++; // '['
        skipWhitespace();
        List<Object> list = new ArrayList<>();
        if (pos < length && input.charAt(pos) == ']') {
            pos++;
            return Collections.unmodifiableList(list);
        }
        while (true) {
            Object value = parseValue(depth);
            list.add(value);
            skipWhitespace();
            if (pos >= length) {
                throw new JsonException("Unterminated JSON array");
            }
            char next = input.charAt(pos);
            if (next == ']') {
                pos++;
                return Collections.unmodifiableList(list);
            }
            if (next != ',') {
                throw new JsonException("Expected ',' or ']' in array at position " + pos);
            }
            pos++;
        }
    }

    private String parseString() {
        pos++; // opening '"'
        StringBuilder sb = new StringBuilder();
        while (pos < length) {
            char c = input.charAt(pos++);
            if (c == '"') {
                return sb.toString();
            }
            if (c < 0x20) {
                throw new JsonException("Unescaped control character in string at position " + (pos - 1));
            }
            if (c == '\\') {
                if (pos >= length) {
                    throw new JsonException("Unterminated escape sequence in string");
                }
                char esc = input.charAt(pos++);
                switch (esc) {
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> sb.append(parseUnicodeEscape());
                    default -> throw new JsonException("Invalid escape sequence '\\" + safeChar(esc) + "' at position " + (pos - 1));
                }
            } else {
                sb.append(c);
            }
        }
        throw new JsonException("Unterminated JSON string");
    }

    private String parseUnicodeEscape() {
        int high = parseHexQuad();
        char ch = (char) high;
        if (Character.isHighSurrogate(ch)) {
            if (pos + 2 > length || input.charAt(pos) != '\\' || input.charAt(pos + 1) != 'u') {
                throw new JsonException("Unpaired high surrogate escape at position " + pos);
            }
            pos += 2;
            int low = parseHexQuad();
            char lowCh = (char) low;
            if (!Character.isLowSurrogate(lowCh)) {
                throw new JsonException("Invalid low surrogate escape at position " + pos);
            }
            return new String(new char[]{ch, lowCh});
        }
        if (Character.isLowSurrogate(ch)) {
            throw new JsonException("Unpaired low surrogate escape at position " + pos);
        }
        return String.valueOf(ch);
    }

    private int parseHexQuad() {
        if (pos + 4 > length) {
            throw new JsonException("Truncated \\uXXXX escape at position " + pos);
        }
        int val = 0;
        for (int i = 0; i < 4; i++) {
            char h = input.charAt(pos++);
            int digit = Character.digit(h, 16);
            if (digit < 0) {
                throw new JsonException("Invalid hex digit in \\uXXXX escape at position " + (pos - 1));
            }
            val = (val << 4) | digit;
        }
        return val;
    }

    private Object parseLiteral(String literal, Object value) {
        if (!input.startsWith(literal, pos)) {
            throw new JsonException("Invalid token at position " + pos);
        }
        pos += literal.length();
        return value;
    }

    private Number parseNumber() {
        int start = pos;
        if (input.charAt(pos) == '-') {
            pos++;
            if (pos >= length) {
                throw new JsonException("Invalid number at position " + start);
            }
        }
        if (input.charAt(pos) == '0') {
            pos++;
            if (pos < length && isDigit(input.charAt(pos))) {
                throw new JsonException("Leading zero in number at position " + start);
            }
        } else if (isDigit(input.charAt(pos))) {
            while (pos < length && isDigit(input.charAt(pos))) {
                pos++;
            }
        } else {
            throw new JsonException("Invalid number at position " + start);
        }

        boolean isFloat = false;
        if (pos < length && input.charAt(pos) == '.') {
            isFloat = true;
            pos++;
            if (pos >= length || !isDigit(input.charAt(pos))) {
                throw new JsonException("Missing fractional digits in number at position " + start);
            }
            while (pos < length && isDigit(input.charAt(pos))) {
                pos++;
            }
        }

        if (pos < length && (input.charAt(pos) == 'e' || input.charAt(pos) == 'E')) {
            isFloat = true;
            pos++;
            if (pos < length && (input.charAt(pos) == '+' || input.charAt(pos) == '-')) {
                pos++;
            }
            if (pos >= length || !isDigit(input.charAt(pos))) {
                throw new JsonException("Missing exponent digits in number at position " + start);
            }
            while (pos < length && isDigit(input.charAt(pos))) {
                pos++;
            }
        }

        String raw = input.substring(start, pos);
        if (!isFloat) {
            try {
                return Long.parseLong(raw);
            } catch (NumberFormatException ignored) {
                // Fall back to finite double check below
            }
        }
        double value = Double.parseDouble(raw);
        if (!Double.isFinite(value)) {
            throw new JsonException("Non-finite number not allowed: " + raw);
        }
        return value;
    }

    private void skipWhitespace() {
        while (pos < length) {
            char c = input.charAt(pos);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                pos++;
            } else {
                break;
            }
        }
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }

    private static String safeChar(char c) {
        if (c < 0x20 || c > 0x7E) {
            return String.format("\\u%04x", (int) c);
        }
        return String.valueOf(c);
    }
}
