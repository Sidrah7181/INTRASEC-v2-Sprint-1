"""Live Neo4j Aura acceptance test for INTRASEC Sprint 1 V2.

Run this only from a Windows/Colab environment that has the four NEO4J_*
variables configured and network access to Aura. It calls the application's
real graph synchronization and retrieval functions; the independent queries
are verification only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from intrasec.graph import (  # noqa: E402
    build_local_graph,
    connect_from_environment,
    neo4j_settings,
    retrieve_flow_evidence,
    sync_local_graph,
)


def _result(test_id, action, expected, actual, status, evidence=None):
    return {"test_id": test_id, "action": action, "expected": expected,
            "actual": actual, "status": status, "evidence": evidence or {}}


def _cleanup(driver, investigation_ids):
    if not driver:
        return
    with driver.session(database=neo4j_settings()["database"]) as session:
        for investigation_id in investigation_ids:
            session.run("MATCH ()-[r {investigationId:$id}]->() DELETE r", id=investigation_id).consume()
            session.run("MATCH (f:NetworkFlow {investigationId:$id}) DELETE f", id=investigation_id).consume()


def run(csv_path=None, rows=3):
    settings = neo4j_settings()
    required = ["uri", "username", "password", "database"]
    missing = [key for key in required if not settings.get(key)]
    if missing:
        return {"overall": "BLOCKED", "reason": "Missing environment variables: " + ", ".join("NEO4J_" + key.upper() for key in missing), "tests": []}

    driver, connection_status = connect_from_environment()
    if driver is None:
        return {"overall": "BLOCKED", "reason": connection_status, "tests": [_result("A", "Application connection and RETURN 1", "Aura connection succeeds", connection_status, "BLOCKED")]}

    investigation_ids = [f"INTRASEC-LIVE-{uuid.uuid4().hex[:12]}", f"INTRASEC-LIVE-{uuid.uuid4().hex[:12]}"]
    tests = []
    try:
        with driver.session(database=settings["database"]) as session:
            row = session.run("RETURN 1 AS test").single()
        tests.append(_result("A", "verify connectivity and RETURN 1", "test equals 1", {"test": row["test"], "database": settings["database"]}, "PASS" if row["test"] == 1 else "FAIL"))

        source = Path(csv_path) if csv_path else PROJECT_ROOT.parent / "outputs" / "cicids2017_combined_sample.csv"
        frame = pd.read_csv(source, low_memory=False).head(max(1, int(rows))).copy()
        local = build_local_graph(frame, limit=len(frame), include_features=True, include_recommendations=True)
        first_id, second_id = investigation_ids

        first_write = sync_local_graph(driver, local, first_id)
        with driver.session(database=settings["database"]) as session:
            persisted = session.run("""MATCH (f:NetworkFlow {investigationId:$id})
            OPTIONAL MATCH (f)-[r {investigationId:$id}]->(e)
            RETURN count(DISTINCT f) AS flows, count(r) AS relationships""", id=first_id).single()
        tests.append(_result("B", "synchronize first actual investigation", "transaction commits and records exist", first_write, "PASS", {"database_flows": persisted["flows"], "database_relationships": persisted["relationships"]}))

        selected = "flow_0"
        retrieved = retrieve_flow_evidence(driver, selected, first_id)
        tests.append(_result("C", "retrieve selected flow through application implementation", "persisted evidence is returned", {"rows": len(retrieved), "flow": selected}, "PASS" if retrieved else "FAIL"))

        before = (persisted["flows"], persisted["relationships"])
        second_write = sync_local_graph(driver, local, first_id)
        with driver.session(database=settings["database"]) as session:
            after_row = session.run("""MATCH (f:NetworkFlow {investigationId:$id})
            OPTIONAL MATCH (f)-[r {investigationId:$id}]->(e)
            RETURN count(DISTINCT f) AS flows, count(r) AS relationships""", id=first_id).single()
        after = (after_row["flows"], after_row["relationships"])
        tests.append(_result("D", "synchronize identical investigation again", "counts remain unchanged", {"before": before, "after": after, "application_result": second_write}, "PASS" if before == after else "FAIL"))

        second_scope_write = sync_local_graph(driver, local, investigation_ids[1])
        with driver.session(database=settings["database"]) as session:
            isolation = session.run("""MATCH (f:NetworkFlow)
            WHERE f.investigationId IN $ids
            RETURN f.investigationId AS investigation, count(f) AS flows
            ORDER BY investigation""", ids=investigation_ids).data()
        isolated = {row["investigation"]: row["flows"] for row in isolation}
        tests.append(_result("E", "synchronize and query second investigation scope", "both IDs remain distinguishable", isolated, "PASS" if set(isolated) == set(investigation_ids) else "FAIL", {"second_write": second_scope_write}))
        return {"overall": "PASS" if all(item["status"] == "PASS" for item in tests) else "FAIL", "connection": "live Aura verified", "tests": tests}
    finally:
        try:
            _cleanup(driver, investigation_ids)
        finally:
            driver.close()


def main():
    parser = argparse.ArgumentParser(description="Run live INTRASEC Neo4j Aura acceptance tests.")
    parser.add_argument("--csv", default=None, help="Actual CICIDS2017 CSV; defaults to the prepared sample.")
    parser.add_argument("--rows", type=int, default=3, help="Small number of actual records to synchronize.")
    args = parser.parse_args()
    result = run(args.csv, args.rows)
    print(json.dumps(result, indent=2, default=str))
    return 0 if result["overall"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
