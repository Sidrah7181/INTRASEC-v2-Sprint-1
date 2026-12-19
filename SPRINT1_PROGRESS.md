# Sprint 1 progress

## Phase 2A — centralized investigation context (implemented)

- Added `intrasec/state.py` with a shared `InvestigationState` separating the full validated dataset from the analyst-selected investigation scope.
- Dataset Workspace is the single normal upload/load entry point. It supports a central row limit and exact label filter.
- Analytical callbacks now consume the shared scope instead of reloading or truncating independent datasets.
- Administrator retraining uses the already loaded full dataset and no longer has a duplicate training CSV upload control.
- Scope changes clear in-memory results and expose a lifecycle message requiring regeneration.
- Added a shared-state test and verified the full sample callback path: 141,538 full rows, 120-row scope, then 50-row DDoS scope.

Phase 2A verification: `python -m pytest -q tests` → 3 passed; Gradio build exposes exactly four tabs.

## Phase 2B — model reliability and analyst outputs (implemented)

- Classification bundles now persist accuracy, weighted and macro precision/recall/F1, per-class reports, confusion matrices, class counts, rare-class warnings, and preprocessing metadata.
- Regression bundles now persist MAE, MSE, RMSE and R², and explicitly reject any artifact whose input schema contains `Flow Duration`.
- Regression training removes `Flow Duration` and `Label` by case-insensitive name before numeric preprocessing; inference applies the saved feature schema and median imputer consistently.
- Traffic Analysis now displays binary and multiclass metrics, confusion-matrix data, rare-class metadata, selected-record explanations for both models, and a global feature-importance plot.
- Flow Duration Prediction now displays all required regression metrics and an observed-versus-predicted plot.
- Existing four-tab layout and Phase 2A shared scope are preserved; normal startup still loads artifacts and never retrains.

Phase 2B verification: `python -m pytest -q tests` → 4 passed; synthetic end-to-end callback test trained all three model types, ran inference on the centralized scope, returned both explanation objects, produced classification and regression plots, and confirmed the regression target was excluded.

## Phase 2C — analyst-controlled threat intelligence explorer (implemented)

- Extended the local NetworkX evidence graph with explicit observed-label versus model-prediction provenance, record-index references, node details and relationship statistics.
- Added independent graph controls for records processed, constructed relationships, rendered nodes, rendered relationships, findings, traversal depth and paths.
- Added attack-category, node-type and relationship-type filtering, feature-evidence and recommendation toggles, selected-flow details, and bounded multi-hop exploration.
- Added visible edge labels, node-type legend, selected-flow labels, graph composition, attack-category, feature-frequency and relationship-statistics visualizations.
- Kept NetworkX independent of Neo4j and removed unsupported timestamp/topology semantics from optional Neo4j evidence persistence.
- GraphML export now uses the same supported evidence-graph schema rather than an endpoint-oriented alternate schema.

Phase 2C verification: `python -m pytest -q tests` → 5 passed; actual CICIDS2017 sample callback test processed 250 records from a 300-row centralized scope, rendered graph and summary figures, returned 40 findings and bounded multi-hop paths, and respected node/relationship/path limits. Gradio build preserved exactly four tabs.

## Phase 2D — investigation reporting and exports (implemented)

- Added state-aware report context assembly. Reports use only current-scope results and are blocked when no current analysis exists or stale revisions are detected.
- Added a professional multi-section PDF investigation report with INTRASEC cover page, executive summary, scope/methodology, interpreted traffic findings, Flow Duration analysis, graph evidence, defensive recommendations, limitations and conclusion, plus page numbers and consistent footer styling.
- Added separate machine-readable exports for classification predictions, regression predictions, findings, scope metadata, JSON investigation results, graph nodes, graph relationships and supported evidence GraphML.
- Added Overview reporting controls for PDF, supporting exports, or both, with a preview, validation messages and downloadable files.
- Kept analytical interpretation in the PDF while retaining detailed records and graph structures in supporting exports.

Phase 2D verification: `python -m pytest -q tests` → 6 passed; actual CICIDS2017 integration trained models on selected real records, ran traffic/duration/graph analysis, generated a 102,242-byte multi-section PDF and 8 supporting exports, verified stale-scope blocking, and confirmed the four-tab Gradio build.

## Phase 2E PDF presentation redesign (implemented)

- Added a publication-style A4 report layout with INTRASEC midnight navy, slate, crimson, teal and light-background palette.
- Added embedded font registration with Inter/DejaVu Sans/Arial fallback resolution; the verified local report embeds Arial font data and FontFile2 resources.
- Redesigned the cover, metadata table, executive summary, scope/methodology, classification, regression, evidence graph, recommendations, reliability and conclusion sections.
- Regenerated report-specific light analytical charts and wrapped long table cells to prevent clipping.
- Generated a fresh report from real CICIDS2017 investigation results: 4 A4 pages, 322,951 bytes, with page numbers and consistent footer/header treatment.
- Rendered and visually inspected every page; no clipped text, overflowing tables or broken page elements remained.

Phase 2E PDF verification: `python -m pytest -q tests` → 6 passed; PDF page count 4; A4 page size; embedded font markers verified; all four rendered pages visually inspected.

## Final acceptance audit

- Audited the actual `INTRASEC_Sprint_1_v2` directory and clean extracted package rather than relying on prior status reports.
- Added parameterized, transaction-based, idempotent Neo4j evidence synchronization with scoped `investigationId`, supported constraints, statistics and selected-flow read-back.
- Added GUI controls for Neo4j connection test, current-scope synchronization and persisted selected-flow retrieval.
- NetworkX remains independent and was verified without Neo4j.
- Real hosted Neo4j connection was attempted and failed at DNS resolution; Docker and local Neo4j CLI were unavailable. This is documented as unavailable, not as credential failure or successful persistence.
- Added controlled driver-double tests for query parameterization, supported labels, transaction behavior and provenance.
- Package test suite after the audit: **8 passed**.
- Added `docs/FINAL_ACCEPTANCE_AUDIT.md` with live/mocked distinction, PDF inspection evidence, application workflow results and remaining limitations.

## Dedicated Neo4j live verification

- Executed DNS, TCP and application driver checks using the configured environment without exposing credentials.
- Actual result: DNS resolution for the hosted Neo4j address failed, so live authentication, writes, commits and read-back are **BLOCKED**, not passed.
- Executed the real GUI connection, synchronization and selected-flow retrieval callbacks; they reported the actual unavailable state and retained NetworkX operation.
- Added `docs/NEO4J_LIVE_INTEGRATION_TEST_REPORT.md` with test-by-test PASS/BLOCKED evidence and the exact controlled/live distinction.
- Added `tests/live_neo4j_acceptance.py`, which exercises the real application persistence and retrieval functions against the user's configured Aura database, checks idempotency and investigation-scope isolation, and cleans up only its generated test records. The exact PowerShell command is documented in the live integration report. It was run in this environment and correctly returned `BLOCKED` because the required environment variables were unavailable here; this is not claimed as a live Aura result.

## Implemented in this workspace

- Colab-first notebook with runtime detection, dependency setup, GitHub clone/access configuration, module import configuration, Drive mounting, persistent/runtime storage separation, package version display, logging, explicit training, and normal saved-model startup.
- CICIDS2017 multi-CSV upload and Drive-directory load workflows. A user-provided archive was processed into a deterministic 5% stratified compact sample across all eight files (141,538 rows, 80 columns, ~54 MB); sample metadata and usage are documented. No synthetic data is used; a separate compact dataset deliverable is available.
- Numeric feature cleaning, schema validation, row limits, reusable classifier/regressor artifacts, binary and attack-category inference, individual explanations, comparison metrics, charts, PDF report generation, optional Neo4j checks, local multi-hop graph reasoning and GraphML exports.
- Four-tab custom-styled Gradio Blocks application wired to Python backend modules.
- Explicit training-versus-startup separation. Normal startup loads saved artifacts and exposes retraining only through a confirmed administrator action.
- Binary benign/malicious model, attack-category model, schema validation, feature contribution explanations and CSV analysis exports.
- Local NetworkX threat graph with Flow to AttackCategory to SecurityRecommendation paths, TrafficFeature evidence nodes, filtering and bounded multi-hop traversal. Neo4j support remains optional.
- Graph pipeline correction. The previous implementation exported GraphML and returned tables without rendering a graph in Gradio. The Threat Intelligence Explorer now renders a labelled NetworkX evidence graph through a `gr.Plot` component, with filtered findings and multi-hop paths alongside it.
- Requirements, `.gitignore`, setup documentation, and this progress record.

## Verification performed

- `python -m compileall -q intrasec` passed; notebook JSON and all 9 code cells parsed.
- Trained and compared ExtraTrees and RandomForest classifiers on all 141,538 sample rows (78 numeric features, 15 labels). ExtraTrees selected by macro F1: held-out accuracy 0.99661, weighted F1 0.99641, macro F1 0.79122, and macro recall 0.77220. RandomForest had slightly higher weighted F1; macro F1 was used because labels are strongly imbalanced.
- Trained and compared both Flow Duration regressors. RandomForest selected after bounding tree depth and leaf size to keep the model artifact manageable: MAE 27,331.64, RMSE 536,438.39, R² 0.99974 in dataset units. Model artifact is about 82 MiB.
- Ran classification and regression inference over the full sample; exported complete result CSVs, metrics, charts and PDF.
- Exported GraphML for 5,000 rows; exercised dashboard, training/reuse, classification inference, regression inference, report, and graph-export callbacks; constructed and launched the four-tab Gradio app locally under Gradio 6.33.1.
- Rebuilt the saved binary, attack-category and regression artifacts from the supplied compact sample. Verified normal startup readiness and inference without retraining.
- Inspected the actual sample schema. It contains `Destination Port`, `Flow Duration`, numeric flow statistics, `Label` and `Source File`, but no source IP, destination IP, flow ID, protocol or timestamp. The graph uses only supported flow, category, feature and recommendation evidence.
- Tested the rendered graph on 5,000 records. It returned a matplotlib figure, 5,047 nodes, 25,000 relationships, 100 filtered findings and 30 bounded multi-hop paths. The Gradio app exposed one graph plot component and launched locally.
- Scores use a random holdout from this sampled dataset and are not independent benchmark results; correlated flows and severe label imbalance can inflate aggregate metrics. Review per-class results before relying on the model.

## External blockers and verification limits

- The connected GitHub account had no accessible INTRASEC repository. The only accessible repository was unrelated. The user will push the delivered project manually; no GitHub writes were made.
- CIC's official download form had returned a server error during initial preparation. The user subsequently supplied the official CSV archive; all eight members were read, all ZIP CRCs passed, and 5% stratified samples were generated from every file and class. The notebook uses the compact sample by upload or Drive raw folder; downloading the full archive is not automated.
- This environment cannot execute a fresh Google Colab runtime, mount the user's Drive, access Colab Secrets, or validate the user's Neo4j instance. Those checks still require Colab and credentials. The supplied MachineLearningCSV features omit source/destination IP fields, so this sample supports flow/attack GraphML but cannot provide IPAddress nodes or Neo4j flow ingestion.
- Colab Drive mounting, Colab Secrets, and public Gradio sharing were not exercised here; local app launch succeeded. Neo4j credentials were not available. The MachineLearningCSV schema lacks endpoint IP fields, so the sample graph cannot populate IPAddress entities or Neo4j flow relationships.
- Hyperparameter comparison is represented by persisted comparison of two bounded tree candidates. A broader search can be added later if runtime budgets allow, while preserving explicit retraining and artifact versioning.

## Latest verification

- `pytest -q tests` passed with 2 tests.
- Notebook JSON and all notebook Python cells parsed successfully.
- Gradio built exactly four tabs and launched locally on port 7862.
- Saved-model traffic inference returned 1,000 preview rows and a CSV export without retraining.
- Saved-model Flow Duration inference returned 1,000 preview rows and a CSV export without retraining.
- Local NetworkX graph construction returned nodes, relationships, filtered findings and multi-hop paths.
