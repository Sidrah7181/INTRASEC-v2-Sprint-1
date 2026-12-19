# INTRASEC Sprint 1 graph diagnostic

## Dataset compatibility

The prepared CICIDS2017 machine-learning sample contains 80 columns after adding the provenance field. The original flow fields include `Destination Port`, `Flow Duration`, packet and byte counters, inter-arrival statistics, TCP flag counts, window fields, and the `Label` column. The prepared sample also contains `Source File`.

The sample does not contain `Source IP`, `Destination IP`, `Flow ID`, protocol, or timestamp fields. Those fields cannot be reconstructed from the supplied CSV and are not created by INTRASEC. The data is sufficient for an evidence graph based on `NetworkFlow` records, observed or predicted `AttackCategory` nodes, `TrafficFeature` nodes derived from actual numeric values, and documented `SecurityRecommendation` nodes.

## Root cause of the previous non-functional experience

The previous graph path constructed a NetworkX graph and exported GraphML, but the Gradio tab returned only tables and JSON. It had no `gr.Plot` or other rendered graph component. A successful GraphML write therefore looked like a graph operation while nothing visible was displayed in the application.

The graph code also attempted endpoint-oriented ingestion when the CSV had no endpoint columns. That is correctly rejected because creating IP nodes would fabricate unsupported data. The local graph itself was usable, but the interface did not expose it visually.

## Current pipeline

1. Dataset Workspace loads the CSV once and stores the validated frame in shared application state.
2. Graph extraction uses the actual `Label` column and numeric traffic fields.
3. NetworkX creates `NetworkFlow`, `AttackCategory`, `TrafficFeature` and `SecurityRecommendation` nodes.
4. Edges are labelled `PREDICTED_AS`, `EXHIBITS_FEATURE` and `HAS_RECOMMENDATION`, with evidence source metadata.
5. Filters select attack categories and flow identifiers.
6. Bounded multi-hop traversal returns flow to category, recommendation and feature paths.
7. `render_local_graph` now creates a visible labelled matplotlib graph with a legend in the Threat Intelligence Explorer `gr.Plot` component.
8. GraphML remains an export. It is no longer the only graph output.

## NetworkX and Neo4j

NetworkX is the functional local graph engine and does not require Neo4j. The hosted Neo4j credential check reached the driver but failed with a DNS resolution error for the configured hosted address. That result does not establish that the credentials are wrong. The application reports Neo4j as optional and unavailable while continuing to render and explore the local graph.

When Neo4j is available, the driver path can be used for persistence and Cypher queries. Endpoint-oriented ingestion remains conditional on genuine endpoint fields being present. The local graph is the truthful fallback for the supplied machine-learning CSV schema.

## Verification

- The sample columns were inspected directly.
- The local graph produced 5,047 nodes and 25,000 relationships for a 5,000-row graph build.
- Filtered attack findings returned real rows.
- Multi-hop paths returned flow to category and category to recommendation paths.
- The rendered graph function returned a matplotlib figure.
- The Gradio application now exposes that figure through a `gr.Plot` component.
- Unit tests and notebook syntax checks passed after the change.
