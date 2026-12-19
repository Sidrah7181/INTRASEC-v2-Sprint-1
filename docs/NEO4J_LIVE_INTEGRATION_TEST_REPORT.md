# Neo4j Live Integration Test Report

Date: 2026-12-19  
Project: INTRASEC Sprint 1 V2

## Configuration and security

The test loaded `NEO4J_URI`, `NEO4J_USERNAME`, `NEO4J_PASSWORD` and `NEO4J_DATABASE` from the supplied local credential file into process environment variables. No credential value was printed, committed or written to a report. The configured database name was consumed by the application but is not reproduced here.

## Live test matrix

| Test ID | Action | Expected | Actual result | Status |
|---|---|---|---|---|
| A1 | Resolve configured Neo4j hostname | DNS address resolves | Windows DNS lookup was denied/failed for the hosted Neo4j hostname | BLOCKED |
| A2 | Test TCP connectivity to port 7687 | TCP connection succeeds | Hostname resolution failed; TCP test could not connect | BLOCKED |
| A3 | Initialize driver and verify connectivity | Driver authenticates and `RETURN 1` succeeds | Neo4j driver reported `ServiceUnavailable: Failed to DNS resolve address ...:7687` | BLOCKED |
| B1 | Synchronize a two-record actual CICIDS2017 scope | Transaction commits | GUI callback attempted the real integration and returned the same DNS `ServiceUnavailable` | BLOCKED |
| C1 | Read back synchronized investigation | Persisted rows are returned from Neo4j | No live write occurred, so no read-back was possible | BLOCKED |
| C2 | Retrieve selected flow evidence | Selected-flow relationships are returned from Neo4j | Callback correctly reported that no Neo4j synchronization was recorded | BLOCKED |
| D1 | Synchronize same investigation twice | No duplicate nodes/relationships | No live transaction was possible | BLOCKED |
| E1 | Synchronize separate investigation ID | Scope records remain isolated | No live transaction was possible | BLOCKED |
| F1 | Invalid/unavailable connection handling | Clear error; local graph remains usable | Neo4j error was clear and NetworkX graph construction/rendering succeeded | PASS |

The ellipsis in the error description above represents the configured host only; no password or token is included.

## Actual application controls

The following GUI callbacks were executed against the real V2 application code:

- Test Neo4j connection: returned the actual DNS/service-unavailable status.
- Synchronize current investigation: returned the actual connection failure and did not claim persistence.
- Retrieve selected flow: reported that no current investigation had been synchronized.
- NetworkX graph construction: succeeded for the same centralized scope while Neo4j was unavailable.

## Supported write model inspected

The implementation now uses only:

Nodes:

- `NetworkFlow`
- `AttackCategory`
- `TrafficFeature`
- `SecurityRecommendation`

Relationships:

- `PREDICTED_AS`
- `EXHIBITS_FEATURE`
- `HAS_RECOMMENDATION`

Writes use parameterized Cypher, explicit investigation IDs, transactions, `MERGE`-based idempotency and supported provenance properties. No IP addresses, endpoints, protocols, timestamps or topology paths are created.

## Controlled tests, not live evidence

The package test suite contains controlled driver-double tests for missing configuration, supported labels, parameterized queries, transaction paths and investigation ID propagation. They passed as part of the package suite, but they are explicitly not evidence of a live Neo4j connection. The one-record controlled synchronization exercised 6 nodes and 5 relationships in the test double.

## Dedicated live acceptance harness

`tests/live_neo4j_acceptance.py` is now the canonical live test. It imports the application's real `connect_from_environment`, `sync_local_graph` and `retrieve_flow_evidence` implementations. It performs an explicit `RETURN 1 AS test`, synchronizes a small scope from the actual CICIDS2017 sample, independently counts persisted records, retrieves a selected flow through the application, repeats the same synchronization to check idempotency, creates a second investigation ID to check scope isolation, and removes only its own test records. It never prints credential values.

Run it from the user's Windows PowerShell session (where the four `NEO4J_*` variables are already configured):

```powershell
Set-Location "C:\path\to\INTRASEC_Sprint_1_v2"
python tests\live_neo4j_acceptance.py --csv "..\outputs\cicids2017_combined_sample.csv" --rows 3
```

The command returns a sanitized JSON matrix. `overall: PASS` is only emitted after live connectivity, write/commit, independent read-back, application retrieval, idempotency and scope-isolation checks all pass. Missing configuration or unreachable Aura produces `overall: BLOCKED`; it is never treated as a successful live test.

## Final conclusion

Live Neo4j integration does **not** meet the live acceptance criteria in this environment because DNS/network access to the configured hosted database is unavailable. Authentication, real writes, commits, read-back, idempotency counts and scope-isolation counts therefore remain **BLOCKED**, not passed.

The NetworkX fallback and all non-database application functionality remain usable. To complete the live acceptance, rerun Tests A–E from a runtime that can resolve and reach the configured Neo4j host, then record the actual database counts and read-back evidence.
