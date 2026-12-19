# INTRASEC Sprint 1 V2 — Final Acceptance Audit

## Project identity

- V2 directory: `INTRASEC_Sprint_1_v2`
- Original Sprint 1 archive: `outputs/INTRASEC_Sprint1_Final.zip` (preserved separately)
- Final source ZIP: `outputs/INTRASEC_Sprint_1_v2.zip`
- Supported evidence schema: `NetworkFlow`, `AttackCategory`, `TrafficFeature`, `SecurityRecommendation`

## Application and data verification

The final V2 package was executed from a clean extraction and passed the complete analyst workflow using real CICIDS2017 records: centralized scope selection, explicit model training, binary/multiclass inference, Flow Duration regression, NetworkX graph investigation, report generation and supporting exports. The scope revision invalidation test blocked report generation after a scope change.

The prepared sample contains 141,538 records and 80 columns. The graph does not create IP addresses, endpoints, protocols, timestamps or topology paths because those fields are absent.

## Neo4j audit

### Implementation

- Reads `NEO4J_URI`, `NEO4J_USERNAME`, `NEO4J_PASSWORD` and `NEO4J_DATABASE` without printing credentials.
- Verifies driver connectivity and executes `RETURN 1` against the configured database.
- Uses parameterized Cypher for node and relationship writes.
- Creates supported uniqueness constraints for scoped flow IDs, categories, features and recommendations.
- Synchronizes only the supported evidence graph, with an explicit `investigationId`.
- Uses `MERGE` for idempotent node and relationship synchronization.
- Retrieves scoped node/relationship statistics and selected-flow evidence.
- Exposes connection test, synchronization and selected-flow retrieval controls in Threat Intelligence Explorer.
- Keeps NetworkX fully independent when Neo4j is unavailable.

### Live availability

Live hosted Neo4j testing was attempted with the supplied configuration. The actual result was a DNS resolution failure for the hosted Neo4j address. This does not establish credential failure. Docker and a local Neo4j CLI were unavailable, so no local disposable Neo4j server could be started.

### Controlled tests

Controlled driver-double tests verified:

- Missing configuration handling.
- Supported node and relationship labels.
- Parameterized write queries.
- No IPAddress, endpoint or fabricated timestamp writes.
- Transaction commit/rollback path.
- Investigation ID propagation.

The controlled one-record synchronization exercised 6 supported nodes and 5 supported relationships in the test double. These are mocked query-path counts, not live database counts.

These tests are not evidence of live database connectivity. No live node or relationship counts are claimed.

## PDF audit

- Format: A4 portrait.
- Final inspected report: 4 pages.
- Fonts: Arial embedded on the Windows audit runtime; `FontFile2` font resources present. Inter is attempted first, with DejaVu Sans and Arial fallbacks.
- Sections: cover, executive summary, scope/profile, methodology, classification, regression, evidence graph, recommendations, reliability/limitations and conclusion.
- Every rendered page was opened and visually inspected for clipping, overflow, table wrapping, charts, headers, footers, numbering and page breaks.

## Test results

- Package test suite: 8 passed.
- Package compilation: passed.
- Extracted package import and four-tab Gradio build: passed.
- Real-data callback workflow: passed.
- PDF, CSV, JSON and GraphML generation: passed.
- Stale-scope protection: passed.
- Live Neo4j integration: not passed or claimed; unavailable because of DNS/runtime limitations.

## Remaining limitations

- A live Neo4j server must be reachable before persistence/read-back can be demonstrated in the user's environment.
- The supplied CICIDS2017 machine-learning CSV cannot support endpoint topology, timestamps or host identity.
- Model evaluation remains a random holdout with duplicates, source-file correlation, imbalance and rare-class instability.
