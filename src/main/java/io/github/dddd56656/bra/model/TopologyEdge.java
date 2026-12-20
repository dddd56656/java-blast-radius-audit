package io.github.dddd56656.bra.model;

/**
 * Immutable edge in a cloud/AI topology manifest.
 */
public record TopologyEdge(String from, String to, EdgeKind kind) {
}
