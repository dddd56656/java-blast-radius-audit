package io.github.dddd56656.bra.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Validated cloud/AI topology manifest (schema version 1).
 */
public final class TopologyManifest {
    public static final int SUPPORTED_SCHEMA_VERSION = 1;

    private final int schemaVersion;
    private final Map<String, Object> metadata;
    private final List<TopologyNode> nodes;
    private final List<TopologyEdge> edges;
    private final Map<String, TopologyNode> nodesById;

    public TopologyManifest(
            int schemaVersion,
            Map<String, Object> metadata,
            List<TopologyNode> nodes,
            List<TopologyEdge> edges
    ) {
        this.schemaVersion = schemaVersion;
        this.metadata = Collections.unmodifiableMap(new LinkedHashMap<>(metadata));
        this.nodes = List.copyOf(nodes);
        this.edges = List.copyOf(edges);
        Map<String, TopologyNode> index = new LinkedHashMap<>();
        for (TopologyNode node : this.nodes) {
            index.put(node.id(), node);
        }
        this.nodesById = Collections.unmodifiableMap(index);
    }

    public int schemaVersion() {
        return schemaVersion;
    }

    public Map<String, Object> metadata() {
        return metadata;
    }

    public List<TopologyNode> nodes() {
        return nodes;
    }

    public List<TopologyEdge> edges() {
        return edges;
    }

    public Map<String, TopologyNode> nodesById() {
        return nodesById;
    }

    public TopologyNode node(String id) {
        return nodesById.get(id);
    }

    public List<TopologyNode> coreWorkloads() {
        return nodes.stream().filter(TopologyNode::isCoreWorkload).toList();
    }
}
