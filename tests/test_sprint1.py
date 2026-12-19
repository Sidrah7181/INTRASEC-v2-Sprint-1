import pandas as pd
import numpy as np
import json
from tempfile import TemporaryDirectory

from intrasec.data import validate_feature_schema
from intrasec.graph import build_local_graph, render_local_graph
from intrasec.state import InvestigationState
from intrasec.models import train_binary_classifier, train_classifiers, train_duration_regressors
from intrasec.reporting import create_investigation_report, export_investigation_bundle
from intrasec.graph import connect_from_environment, sync_local_graph


def test_schema_validation_reports_missing_features():
    report = validate_feature_schema(pd.DataFrame({"A": [1]}), ["A", "B"])
    assert report["compatible"] is False
    assert report["missing"] == ["B"]


def test_local_graph_has_multihop_recommendation_path():
    frame = pd.DataFrame({"Flow Duration": [10], "Label": ["DDoS"], "Feature": [99]})
    graph = build_local_graph(frame, predictions=["DDoS"], limit=1)
    paths = graph.investigate("flow_0", hops=3)
    assert graph.stats()["nodes"] >= 3
    assert any(path["relationships"] == ["PREDICTED_AS", "HAS_RECOMMENDATION"] for path in paths)


def test_shared_state_keeps_full_dataset_and_selected_scope_separate():
    state = InvestigationState()
    frame = pd.DataFrame({"Label": ["BENIGN", "DDoS", "BENIGN"], "Flow Duration": [1, 2, 3]})
    state.set_dataset(frame, source_files=["sample.csv"], scope_limit=2, label_filter="All labels")
    assert len(state.full_frame) == 3
    assert len(state.scope_frame) == 2
    state.set_scope(scope_limit=10, label_filter="DDoS")
    assert len(state.full_frame) == 3
    assert len(state.scope_frame) == 1
    assert state.scope_metadata()["label_filter"] == "DDoS"
    assert "previous results" in state.status


def test_models_report_rubric_metrics_and_regression_excludes_target():
    rng = np.random.default_rng(7)
    n = 48
    x = pd.DataFrame({"packet_feature": rng.normal(size=n), "byte_feature": rng.normal(size=n),
                      "Flow Duration": rng.uniform(1, 100, size=n),
                      "Label": ["BENIGN", "DDoS", "PortScan"] * 16})
    features = x.drop(columns="Label")
    with TemporaryDirectory() as directory:
        binary = train_binary_classifier(features.drop(columns="Flow Duration"), x["Label"], directory, reuse=False)
        multiclass, _ = train_classifiers(features.drop(columns="Flow Duration"), x["Label"], directory, reuse=False)
        regression, _ = train_duration_regressors(x, directory, reuse=False)
    for bundle in (binary, multiclass):
        assert {"accuracy", "precision_weighted", "recall_weighted", "f1_weighted", "precision_macro", "recall_macro", "f1_macro", "confusion_matrix"}.issubset(bundle["metrics"])
    assert {"mae", "mse", "rmse", "r2"}.issubset(regression["metrics"])
    assert all(str(column).strip().lower() != "flow duration" for column in regression["features"])


def test_graph_controls_filter_evidence_and_bound_rendering():
    frame = pd.DataFrame({"Label": ["DDoS", "PortScan"], "Flow Duration": [10, 20],
                          "Packet Feature": [99, 3], "Byte Feature": [4, 88]})
    graph = build_local_graph(frame, predictions=["DDoS", "PortScan"], limit=2,
                              include_features=True, include_recommendations=True, max_edges=5)
    stats = graph.stats()
    assert stats["relationships"] <= 5
    view = graph.filtered(relationship_types=["PREDICTED_AS"], node_types=["NetworkFlow", "AttackCategory"], max_nodes=4, max_edges=2)
    assert set(edge[2]["relationship"] for edge in view.graph.edges(data=True)) == {"PREDICTED_AS"}
    assert len(graph.investigate("flow_0", hops=3, max_paths=2)) <= 2
    figure = render_local_graph(graph, selected_flow="flow_0", max_nodes=4, max_edges=2)
    assert figure is not None


def test_investigation_report_and_supporting_exports_use_current_evidence():
    frame = pd.DataFrame({"flow": ["flow_0"], "Observed Label": ["DDoS"], "Prediction": ["DDoS"], "Confidence": [0.9]})
    graph = build_local_graph(pd.DataFrame({"Label": ["DDoS"], "Flow Duration": [10], "Feature": [99]}), predictions=["DDoS"], limit=1)
    context = {"metadata": {"reference": "TEST-1", "generated_at": "now", "dataset_name": "sample.csv", "source": "sample.csv", "status": "review"},
               "scope": {"full_dataset_rows": 1, "investigation_scope_rows": 1, "scope_limit": 1, "label_filter": "All labels", "state_revision": 1},
               "traffic": {"frame": frame, "rows": 1, "benign": 0, "malicious": 1, "categories": {"DDoS": 1}, "suspicious_count": 1, "metrics": {"accuracy": 1.0}},
               "regression": {}, "graph": {"local": graph, "findings": graph.query(), "nodes": graph.stats()["nodes"], "relationships": graph.stats()["relationships"], "recommendations": {"DDoS": "Review rate limiting."}}}
    with TemporaryDirectory() as directory:
        pdf = create_investigation_report(context, f"{directory}/report.pdf")
        files = export_investigation_bundle(context, directory)
        assert pdf.exists() and pdf.stat().st_size > 1000
        assert {"classification_predictions.csv", "investigation_scope.json", "investigation_results.json", "graph_nodes.csv", "graph_relationships.csv", "investigation_evidence_graph.graphml"}.issubset({p.name for p in files})
        payload = json.loads((__import__('pathlib').Path(directory) / "investigation_results.json").read_text(encoding="utf-8"))
        assert {"metadata", "scope", "traffic", "regression", "graph"}.issubset(payload)


class _FakeResult:
    def consume(self):
        return None


class _FakeTransaction:
    def __init__(self, calls): self.calls = calls
    def run(self, query, **params):
        self.calls.append((query, params)); return _FakeResult()
    def commit(self): self.calls.append(("COMMIT", {}))
    def rollback(self): self.calls.append(("ROLLBACK", {}))


class _FakeSession:
    def __init__(self, calls): self.calls = calls
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def run(self, query, **params):
        self.calls.append((query, params)); return _FakeResult()
    def begin_transaction(self): return _FakeTransaction(self.calls)


class _FakeDriver:
    def __init__(self): self.calls = []
    def session(self, **kwargs): return _FakeSession(self.calls)


def test_neo4j_missing_configuration_is_explicit(monkeypatch):
    for key in ("NEO4J_URI", "NEO4J_USERNAME", "NEO4J_PASSWORD", "NEO4J_DATABASE"):
        monkeypatch.delenv(key, raising=False)
    driver, status = connect_from_environment()
    assert driver is None
    assert "NEO4J_URI" in status


def test_neo4j_sync_uses_supported_parameterized_evidence_schema():
    frame = pd.DataFrame({"Label": ["DDoS"], "Flow Duration": [10], "Feature": [99]})
    graph = build_local_graph(frame, predictions=["DDoS"], limit=1)
    driver = _FakeDriver()
    result = sync_local_graph(driver, graph, "INTRASEC-TEST")
    assert result["nodes"] >= 3 and result["relationships"] >= 3
    queries = "\n".join(query for query, _ in driver.calls)
    assert "MERGE" in queries and "IPAddress" not in queries and "datetime" not in queries
    assert all("$" in query or query.startswith("CREATE CONSTRAINT") or query == "COMMIT" for query, _ in driver.calls)
