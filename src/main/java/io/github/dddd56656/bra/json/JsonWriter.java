package io.github.dddd56656.bra.json;

import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Deterministic RFC 8259 JSON emitter with safe escaping and optional canonical key sorting.
 */
public final class JsonWriter {
    private JsonWriter() {
    }

    public static String write(Object value) {
        return write(value, false, false);
    }

    public static String writePretty(Object value) {
        return write(value, true, false);
    }

    public static String writeCanonical(Object value) {
        return write(value, false, true);
    }

    public static String write(Object value, boolean pretty, boolean sortKeys) {
        StringBuilder sb = new StringBuilder();
        emit(sb, value, pretty, sortKeys, 0);
        return sb.toString();
    }

    private static void emit(StringBuilder sb, Object value, boolean pretty, boolean sortKeys, int indent) {
        if (value == null) {
            sb.append("null");
        } else if (value instanceof Boolean b) {
            sb.append(b ? "true" : "false");
        } else if (value instanceof Long l) {
            sb.append(l);
        } else if (value instanceof Integer i) {
            sb.append(i);
        } else if (value instanceof Double d) {
            if (!Double.isFinite(d)) {
                throw new JsonException("Cannot serialize non-finite double: " + d);
            }
            sb.append(d == -0.0d ? "0.0" : Double.toString(d));
        } else if (value instanceof Number n) {
            double d = n.doubleValue();
            if (!Double.isFinite(d)) {
                throw new JsonException("Cannot serialize non-finite number: " + n);
            }
            sb.append(n);
        } else if (value instanceof String s) {
            emitString(sb, s);
        } else if (value instanceof Map<?, ?> rawMap) {
            emitObject(sb, rawMap, pretty, sortKeys, indent);
        } else if (value instanceof List<?> list) {
            emitArray(sb, list, pretty, sortKeys, indent);
        } else {
            throw new JsonException("Unsupported JSON value type: " + value.getClass().getName());
        }
    }

    private static void emitObject(StringBuilder sb, Map<?, ?> rawMap, boolean pretty, boolean sortKeys, int indent) {
        sb.append('{');
        if (rawMap.isEmpty()) {
            sb.append('}');
            return;
        }
        Iterable<? extends Map.Entry<?, ?>> entries;
        if (sortKeys) {
            TreeMap<String, Object> sorted = new TreeMap<>();
            for (Map.Entry<?, ?> entry : rawMap.entrySet()) {
                if (!(entry.getKey() instanceof String k)) {
                    throw new JsonException("JSON object key must be a String");
                }
                sorted.put(k, entry.getValue());
            }
            entries = sorted.entrySet();
        } else {
            entries = rawMap.entrySet();
        }
        boolean first = true;
        for (Map.Entry<?, ?> entry : entries) {
            if (!(entry.getKey() instanceof String key)) {
                throw new JsonException("JSON object key must be a String");
            }
            if (!first) {
                sb.append(',');
            }
            first = false;
            if (pretty) {
                sb.append('\n');
                appendIndent(sb, indent + 1);
            }
            emitString(sb, key);
            sb.append(pretty ? ": " : ":");
            emit(sb, entry.getValue(), pretty, sortKeys, indent + 1);
        }
        if (pretty) {
            sb.append('\n');
            appendIndent(sb, indent);
        }
        sb.append('}');
    }

    private static void emitArray(StringBuilder sb, List<?> list, boolean pretty, boolean sortKeys, int indent) {
        sb.append('[');
        if (list.isEmpty()) {
            sb.append(']');
            return;
        }
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            if (pretty) {
                sb.append('\n');
                appendIndent(sb, indent + 1);
            }
            emit(sb, list.get(i), pretty, sortKeys, indent + 1);
        }
        if (pretty) {
            sb.append('\n');
            appendIndent(sb, indent);
        }
        sb.append(']');
    }

    public static String escapeString(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 2);
        emitString(sb, s);
        return sb.toString();
    }

    private static void emitString(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }

    private static void appendIndent(StringBuilder sb, int level) {
        for (int i = 0; i < level; i++) {
            sb.append("  ");
        }
    }
}
