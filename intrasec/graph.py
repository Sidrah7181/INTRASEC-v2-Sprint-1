"""Optional Neo4j graph operations and portable GraphML exports."""
from pathlib import Path
import os
import pandas as pd

RECOMMENDATIONS = {
    "BENIGN": "No attack-specific recommendation. Continue monitoring and validate unusual outliers.",
    "DDoS": "Review rate limiting, upstream filtering and service capacity controls.",
    "DoS Hulk": "Review web-service request throttling, WAF rules and saturation indicators.",
    "PortScan": "Review exposed services, segmentation and access-control logs.",
    "FTP-Patator": "Review FTP exposure, authentication policy and brute-force controls.",
    "SSH-Patator": "Review SSH exposure, key-based authentication and login throttling.",
    "Bot": "Review endpoint telemetry, outbound connections and host isolation procedures.",
    "Infiltration": "Review host integrity, downloaded files and lateral movement controls.",
}


class LocalThreatGraph:
    """NetworkX fallback with the same investigation concepts as the Neo4j path."""
    def __init__(self):
        import networkx as nx
        self.graph = nx.MultiDiGraph()

    def add_dataframe(self, frame, predictions=None, limit=5000, include_features=True,
                      include_recommendations=True, max_edges=None):
        label_col = next((c for c in frame.columns if str(c).strip().lower() == "label"), None)
        pred_values = list(predictions) if predictions is not None else None
        built_edges = 0
        for ordinal, (source_index, row) in enumerate(frame.head(limit).iterrows()):
            # CICIDS2017 ML CSVs have no Flow ID. This is an internal stable
            # record reference, never an invented endpoint or network identity.
            flow_id = f"flow_{ordinal}"
            observed = str(row[label_col]) if label_col and pd.notna(row[label_col]) else None
            predicted = str(pred_values[ordinal]) if pred_values is not None and ordinal < len(pred_values) else observed
            category = predicted or "Unknown"
            self.graph.add_node(flow_id, entity_type="NetworkFlow", record_index=int(source_index),
                                observed_label=observed or "Unavailable", predicted_label=category,
                                prediction_source="model_prediction" if pred_values is not None else "observed_label")
            attack_id = f"attack_{category}"
            self.graph.add_node(attack_id, entity_type="AttackCategory", name=category)
            if max_edges is None or built_edges < max_edges:
                self.graph.add_edge(flow_id, attack_id, relationship="PREDICTED_AS",
                                    evidence="model_prediction" if pred_values is not None else "observed_label")
                built_edges += 1
            recommendation = RECOMMENDATIONS.get(category, "Review the associated traffic evidence and validate controls for this category.")
            if include_recommendations:
                rec_id = f"recommendation_{category}"
                self.graph.add_node(rec_id, entity_type="SecurityRecommendation", text=recommendation)
                if not self.graph.has_edge(attack_id, rec_id) and (max_edges is None or built_edges < max_edges):
                    self.graph.add_edge(attack_id, rec_id, relationship="HAS_RECOMMENDATION", evidence="documented_guidance")
                    built_edges += 1
            numeric = pd.to_numeric(row, errors="coerce")
            if include_features:
                numeric = numeric.drop(labels=[c for c in (label_col, "Source File") if c], errors="ignore")
            else:
                numeric = pd.Series(dtype=float)
            for feature, value in numeric.dropna().nlargest(3).items():
                feature_id = f"feature_{str(feature).replace(' ', '_')}"
                self.graph.add_node(feature_id, entity_type="TrafficFeature", name=str(feature), value=float(value))
                if max_edges is None or built_edges < max_edges:
                    self.graph.add_edge(flow_id, feature_id, relationship="EXHIBITS_FEATURE", evidence="record_value")
                    built_edges += 1
        return self

    def stats(self):
        from collections import Counter
        return {"nodes": self.graph.number_of_nodes(), "relationships": self.graph.number_of_edges(),
                "node_types": dict(Counter(data.get("entity_type", "Unknown") for _, data in self.graph.nodes(data=True))),
                "relationship_types": dict(Counter(data.get("relationship", "Unknown") for _, _, data in self.graph.edges(data=True)))}

    def filtered(self, relationship_types=None, node_types=None, max_nodes=None, max_edges=None):
        """Return a bounded investigation view without changing the source graph."""
        import networkx as nx
        relationship_types = set(relationship_types or [])
        node_types = set(node_types or [])
        edges = [(u, v, k, d) for u, v, k, d in self.graph.edges(keys=True, data=True)
                 if not relationship_types or d.get("relationship") in relationship_types]
        if max_edges is not None:
            edges = edges[:max(0, int(max_edges))]
        nodes = set()
        for u, v, _, _ in edges:
            nodes.update((u, v))
        if node_types:
            nodes = {n for n in nodes if self.graph.nodes[n].get("entity_type") in node_types}
            edges = [(u, v, k, d) for u, v, k, d in edges if u in nodes and v in nodes]
        if max_nodes is not None:
            keep = set(list(nodes)[:max(0, int(max_nodes))])
            nodes = keep
            edges = [(u, v, k, d) for u, v, k, d in edges if u in keep and v in keep]
        view = LocalThreatGraph()
        view.graph = nx.MultiDiGraph()
        view.graph.add_nodes_from((n, self.graph.nodes[n]) for n in nodes)
        view.graph.add_edges_from((u, v, k, d) for u, v, k, d in edges)
        return view

    def investigate(self, flow_id, hops=3, max_paths=100):
        if flow_id not in self.graph:
            return []
        nx = __import__("networkx")
        paths = []
        # Restrict exploration to descendants of the selected flow. This keeps
        # multi-hop investigation responsive even for thousands of records.
        reachable = list(nx.descendants(self.graph, flow_id))[:200]
        for target in reachable:
            try:
                for path in nx.all_simple_paths(self.graph, flow_id, target, cutoff=hops):
                    relationships = []
                    for left, right in zip(path, path[1:]):
                        edge_data = self.graph.get_edge_data(left, right) or {}
                        first = next(iter(edge_data.values()), {})
                        relationships.append(first.get("relationship"))
                    paths.append({"path": path, "relationships": relationships})
                    if len(paths) >= max_paths:
                        return paths
            except (ValueError, nx.NetworkXNoPath):
                continue
        return paths

    def query(self, attack=None):
        rows = []
        for node, data in self.graph.nodes(data=True):
            if data.get("entity_type") == "NetworkFlow":
                pred = data.get("predicted_label")
                if attack and pred != attack:
                    continue
                rows.append({"flow": node, "record_index": data.get("record_index"), "prediction": pred,
                             "observed_label": data.get("observed_label"), "prediction_source": data.get("prediction_source"),
                             "recommendation": RECOMMENDATIONS.get(pred, "Review traffic evidence and controls.")})
        return rows

    def node_details(self, node_id):
        if not node_id or node_id not in self.graph:
            return {"message": "Select a valid graph node or finding."}
        data = dict(self.graph.nodes[node_id])
        connected = []
        for left, right, edge in self.graph.in_edges(node_id, data=True):
            connected.append({"direction": "in", "node": left, "relationship": edge.get("relationship")})
        for left, right, edge in self.graph.out_edges(node_id, data=True):
            connected.append({"direction": "out", "node": right, "relationship": edge.get("relationship")})
        return {"node": node_id, "attributes": data, "connected_evidence": connected}


def build_local_graph(frame, predictions=None, limit=5000, include_features=True,
                      include_recommendations=True, max_edges=None):
    return LocalThreatGraph().add_dataframe(frame, predictions=predictions, limit=limit,
                                            include_features=include_features,
                                            include_recommendations=include_recommendations,
                                            max_edges=max_edges)


def render_local_graph(local_graph, selected_flow=None, max_nodes=80, max_edges=160,
                       relationship_types=None, node_types=None):
    """Render the evidence graph as a visible matplotlib figure for Gradio."""
    import matplotlib.pyplot as plt
    import networkx as nx
    graph = local_graph.filtered(relationship_types=relationship_types, node_types=node_types,
                                max_nodes=max_nodes, max_edges=max_edges).graph
    if selected_flow and selected_flow in graph:
        keep = {selected_flow} | set(nx.descendants(graph, selected_flow))
        graph = graph.subgraph(list(keep)[:max_nodes]).copy()
    fig, ax = plt.subplots(figsize=(12, 7), facecolor="#0B0F19")
    ax.set_facecolor("#151D2B")
    if graph.number_of_nodes() == 0:
        ax.text(.5, .5, "No evidence-supported graph can be rendered", ha="center", va="center", color="#F1F5F9")
        ax.axis("off")
        return fig
    positions = nx.spring_layout(graph, seed=42, k=1.4)
    palette = {"NetworkFlow": "#38BDF8", "AttackCategory": "#EF4444", "SecurityRecommendation": "#22C55E", "TrafficFeature": "#F59E0B"}
    colors = [palette.get(graph.nodes[node].get("entity_type"), "#94A3B8") for node in graph.nodes]
    nx.draw_networkx_edges(graph, positions, ax=ax, edge_color="#64748B", alpha=.65, arrows=True, arrowsize=12)
    edge_labels = {(u, v): d.get("relationship", "") for u, v, d in graph.edges(data=True)}
    nx.draw_networkx_edge_labels(graph, positions, edge_labels=edge_labels, ax=ax, font_size=6, font_color="#CBD5E1")
    nx.draw_networkx_nodes(graph, positions, ax=ax, node_color=colors, node_size=600, alpha=.95, linewidths=.8, edgecolors="#E2E8F0")
    labels = {}
    for node, data in graph.nodes(data=True):
        kind = data.get("entity_type", "Entity")
        label = data.get("name") or data.get("predicted_label") or data.get("text") or node
        if kind == "NetworkFlow":
            label = f"{node}\nObserved: {data.get('observed_label')}\nPredicted: {data.get('predicted_label')}"
        labels[node] = f"{kind}\n{str(label)[:24]}"
    nx.draw_networkx_labels(graph, positions, labels=labels, ax=ax, font_size=7, font_color="#F1F5F9")
    ax.set_title("Evidence-supported threat relationship graph", color="#F1F5F9", pad=14)
    legend = [plt.Line2D([0], [0], marker="o", color="w", label=kind, markerfacecolor=color, markersize=9) for kind, color in palette.items()]
    ax.legend(handles=legend, loc="upper left", frameon=False, labelcolor="#F1F5F9", fontsize=8)
    ax.axis("off")
    fig.tight_layout()
    return fig


def multi_hop_cypher(flow_id=None):
    """Parameterized Cypher for Flow -> AttackCategory -> Recommendation paths."""
    return ("MATCH p=(f:NetworkFlow)-[:PREDICTED_AS]->(a:AttackCategory)"
            "-[:HAS_RECOMMENDATION]->(r:SecurityRecommendation) "
            "WHERE ($flow_id IS NULL OR f.id = $flow_id) AND ($investigation_id IS NULL OR f.investigationId = $investigation_id) RETURN p, f, a, r LIMIT 100")


def neo4j_settings():
    """Read Neo4j configuration without ever returning the password."""
    return {"uri": os.environ.get("NEO4J_URI"), "username": os.environ.get("NEO4J_USERNAME"),
            "password": os.environ.get("NEO4J_PASSWORD"), "database": os.environ.get("NEO4J_DATABASE", "neo4j")}


def connect_from_environment():
    values = neo4j_settings()
    if not all(values[k] for k in ("uri", "username", "password")):
        return None, "Neo4j unavailable: add NEO4J_URI, NEO4J_USERNAME and NEO4J_PASSWORD to Colab Secrets."
    try:
        from neo4j import GraphDatabase
        driver = GraphDatabase.driver(values["uri"], auth=(values["username"], values["password"]), connection_timeout=10)
        driver.verify_connectivity()
        with driver.session(database=values["database"]) as session:
            session.run("RETURN 1 AS connected").consume()
        return driver, f"Neo4j connection verified (database: {values['database']})."
    except Exception as exc:
        return None, f"Neo4j unavailable: {type(exc).__name__}: {str(exc).split('password')[0].strip()}"


def _session(driver):
    settings = neo4j_settings()
    return driver.session(database=settings["database"])


def ensure_neo4j_schema(driver):
    """Create only supported uniqueness constraints; safe to run repeatedly."""
    if driver is None:
        raise RuntimeError("Neo4j is unavailable.")
    queries = [
        "CREATE CONSTRAINT network_flow_scope_id IF NOT EXISTS FOR (n:NetworkFlow) REQUIRE (n.investigationId, n.id) IS UNIQUE",
        "CREATE CONSTRAINT attack_category_scope_name IF NOT EXISTS FOR (n:AttackCategory) REQUIRE (n.name) IS UNIQUE",
        "CREATE CONSTRAINT traffic_feature_name IF NOT EXISTS FOR (n:TrafficFeature) REQUIRE (n.name) IS UNIQUE",
        "CREATE CONSTRAINT recommendation_category IF NOT EXISTS FOR (n:SecurityRecommendation) REQUIRE (n.id) IS UNIQUE",
    ]
    with _session(driver) as session:
        for query in queries:
            session.run(query).consume()
    return len(queries)


def _safe_properties(properties):
    allowed = {}
    for key, value in (properties or {}).items():
        if isinstance(value, (str, int, float, bool)) or value is None:
            allowed[str(key)] = value
        else:
            allowed[str(key)] = str(value)
    return allowed


def sync_local_graph(driver, local_graph, investigation_id, limit=None):
    """Persist a LocalThreatGraph using parameterized, idempotent Cypher."""
    if driver is None:
        raise RuntimeError("Neo4j is unavailable; local NetworkX remains active.")
    ensure_neo4j_schema(driver)
    graph = local_graph.graph
    nodes = list(graph.nodes(data=True))[:limit] if limit else list(graph.nodes(data=True))
    node_ids = {node for node, _ in nodes}
    edges = [(u, v, data) for u, v, data in graph.edges(data=True) if u in node_ids and v in node_ids]
    labels = {"NetworkFlow": "NetworkFlow", "AttackCategory": "AttackCategory", "TrafficFeature": "TrafficFeature", "SecurityRecommendation": "SecurityRecommendation"}
    relationship_queries = {
        "PREDICTED_AS": "MATCH (a:NetworkFlow {id:$source, investigationId:$investigation_id}), (b:AttackCategory {name:$target}) MERGE (a)-[r:PREDICTED_AS {investigationId:$investigation_id}]->(b) SET r += $props",
        "EXHIBITS_FEATURE": "MATCH (a:NetworkFlow {id:$source, investigationId:$investigation_id}), (b:TrafficFeature {name:$target}) MERGE (a)-[r:EXHIBITS_FEATURE {investigationId:$investigation_id}]->(b) SET r += $props",
        "HAS_RECOMMENDATION": "MATCH (a:AttackCategory {name:$source}), (b:SecurityRecommendation {id:$target}) MERGE (a)-[r:HAS_RECOMMENDATION {investigationId:$investigation_id}]->(b) SET r += $props",
    }
    with _session(driver) as session:
        tx = session.begin_transaction()
        try:
            for node, data in nodes:
                entity = data.get("entity_type")
                if entity not in labels:
                    continue
                props = _safe_properties(data)
                if entity == "NetworkFlow":
                    props["investigationId"] = investigation_id
                    props["id"] = node
                    query = "MERGE (n:NetworkFlow {id:$id, investigationId:$investigation_id}) SET n += $props"
                    tx.run(query, id=node, investigation_id=investigation_id, props=props)
                elif entity == "AttackCategory":
                    query = "MERGE (n:AttackCategory {name:$name}) SET n += $props"
                    tx.run(query, name=str(data.get("name", node)), investigation_id=investigation_id, props=props)
                elif entity == "TrafficFeature":
                    query = "MERGE (n:TrafficFeature {name:$name}) SET n += $props"
                    tx.run(query, name=str(data.get("name", node)), investigation_id=investigation_id, props=props)
                else:
                    props["id"] = node
                    query = "MERGE (n:SecurityRecommendation {id:$id}) SET n += $props"
                    tx.run(query, id=node, investigation_id=investigation_id, props=props)
            for source, target, data in edges:
                relationship = data.get("relationship")
                query = relationship_queries.get(relationship)
                if not query:
                    continue
                source_value = source if relationship != "HAS_RECOMMENDATION" else str(graph.nodes[source].get("name", source))
                target_value = target if relationship == "HAS_RECOMMENDATION" else str(graph.nodes[target].get("name", target))
                tx.run(query, source=source_value, target=target_value, investigation_id=investigation_id, props=_safe_properties(data))
            tx.commit()
        except Exception:
            tx.rollback()
            raise
    return {"investigation_id": investigation_id, "nodes": len(nodes), "relationships": len(edges)}


def neo4j_evidence_statistics(driver, investigation_id=None):
    if driver is None:
        raise RuntimeError("Neo4j is unavailable.")
    with _session(driver) as session:
        if investigation_id:
            node_rows = session.run("""MATCH (f:NetworkFlow {investigationId:$investigation_id})
            OPTIONAL MATCH (f)-[r]->(e)
            WITH collect(DISTINCT f) + collect(DISTINCT e) AS entities
            UNWIND entities AS n WHERE n IS NOT NULL
            RETURN labels(n)[0] AS type, count(DISTINCT n) AS count ORDER BY type""", investigation_id=investigation_id).data()
            rel_rows = session.run("MATCH ()-[r {investigationId:$investigation_id}]->() RETURN type(r) AS type, count(r) AS count ORDER BY type", investigation_id=investigation_id).data()
        else:
            node_rows = session.run("MATCH (n) RETURN labels(n)[0] AS type, count(n) AS count ORDER BY type").data()
            rel_rows = session.run("MATCH ()-[r]->() RETURN type(r) AS type, count(r) AS count ORDER BY type").data()
    return {"nodes": {row["type"]: row["count"] for row in node_rows}, "relationships": {row["type"]: row["count"] for row in rel_rows}}


def retrieve_flow_evidence(driver, flow_id, investigation_id):
    if driver is None:
        raise RuntimeError("Neo4j is unavailable.")
    query = """MATCH (f:NetworkFlow {id:$flow_id, investigationId:$investigation_id})-[r]->(e)
    OPTIONAL MATCH (e)-[r2:HAS_RECOMMENDATION {investigationId:$investigation_id}]->(rec:SecurityRecommendation)
    RETURN f.id AS flow, f.observed_label AS observed_label, f.predicted_label AS predicted_label,
           type(r) AS relationship, labels(e)[0] AS entity_type, e.name AS name, e.text AS text,
           e.value AS value, rec.id AS recommendation_id, rec.text AS recommendation_text
    ORDER BY relationship, entity_type, name"""
    with _session(driver) as session:
        return [dict(record) for record in session.run(query, flow_id=flow_id, investigation_id=investigation_id)]


def ingest_flows(driver, frame, limit=5000):
    graph = build_local_graph(frame, limit=limit)
    return sync_local_graph(driver, graph, investigation_id="legacy", limit=None)["nodes"]


def graph_statistics(driver):
    return neo4j_evidence_statistics(driver)["nodes"]


def export_graphml(frame, path, limit=5000, predictions=None, include_features=True, include_recommendations=True):
    import networkx as nx
    graph = build_local_graph(frame, predictions=predictions, limit=limit,
                              include_features=include_features,
                              include_recommendations=include_recommendations).graph
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    nx.write_graphml(graph, path)
    return path
