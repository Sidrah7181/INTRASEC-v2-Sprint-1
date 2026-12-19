# INTRASEC — Sprint 1

INTRASEC Sprint 1 is a Colab-first offline network-flow investigation platform for CICIDS2017 records. It supports saved-model binary and attack-category classification, Flow Duration regression, individual prediction explanations, a traversable NetworkX threat graph with optional Neo4j support, Drive-persisted artifacts, reports and a four-tab Gradio investigation interface.

## Start in Google Colab

For the complete first-time deployment and training walkthrough, see [docs/COLAB_GUIDE.md](docs/COLAB_GUIDE.md).
For day-to-day analyst instructions inside the four-tab application, see [docs/APP_USER_GUIDE.md](docs/APP_USER_GUIDE.md).

1. Put the repository on GitHub and open `INTRASEC_Sprint1.ipynb` in Colab.
2. In the notebook's first setup cell, set `REPO_URL` to the GitHub clone URL (or leave it empty when the notebook is already running from a cloned repository).
3. Run cells from top to bottom. Dependencies are installed from `requirements.txt`; already compatible packages are retained. The notebook mounts Drive and creates `MyDrive/INTRASEC/{raw,processed,models,results,graphs,reports,visualizations}`.
4. For a quick run, download the prepared `cicids2017_combined_sample.csv` (141,538 rows, about 54 MB) from the conversation and upload it through the notebook, or place it in `MyDrive/INTRASEC/raw/`. The notebook loads this complete sample by default. For the full dataset, obtain the official CICIDS2017 `MachineLearningCSV.zip` from the [Canadian Institute for Cybersecurity](https://www.unb.ca/cic/datasets/ids-2017.html), then extract CSV files to the same Drive folder. No dataset is bundled or silently downloaded.
5. Run the initial training cell once. It explicitly creates the binary classifier, attack-category classifier, regression model, schemas and metadata. On later launches skip that cell and run the normal startup cell. It loads saved artifacts from Drive and does not require the training dataset.

A supplied CICIDS2017 archive was CRC-checked and sampled locally; archive sizes and source schema are recorded in `docs/DATASET_AND_STORAGE.md`. The notebook does not silently download or fabricate data.

## Repository layout

```text
intrasec/                    Python backend and Gradio interface
INTRASEC_Sprint1.ipynb       Executable Colab workflow
requirements.txt             Compatible runtime dependencies
docs/                        Dataset, storage and execution notes
SPRINT1_PROGRESS.md          Implementation and verification status
```

## Neo4j (optional)

In Colab, add `NEO4J_URI`, `NEO4J_USERNAME`, and `NEO4J_PASSWORD` under Secrets and enable notebook access. Credentials are read into process environment variables and never printed. All non-database functionality remains usable without them. Without a connection, GraphML export remains available. The supplied MachineLearningCSV variant has no endpoint IP fields, so its graph export contains NetworkFlow and Attack nodes but cannot add IPAddress entities or ingest endpoint relationships into Neo4j.

## Application tabs

The four primary tabs are Overview, Traffic Analysis, Flow Duration Prediction and Threat Intelligence Explorer. Overview shows readiness and provides the explicit administrator retraining action. Traffic Analysis validates a new compatible CSV, separates observed labels from predictions, produces binary and attack-category findings, and explains a selected record. Flow Duration Prediction estimates duration and shows observed values and errors when available. Threat Intelligence Explorer builds a local graph from record evidence, model predictions, high-valued numeric features and documented recommendations, then exposes multi-hop paths. Normal inference never retrains models.

## Phase 2A shared investigation context

The Overview → Dataset Workspace is the single normal dataset entry point. It loads the full validated dataset once, then creates an analyst-selected investigation scope using a row limit and optional exact label filter. The full dataset and scope are kept separate in `intrasec.state.InvestigationState`. Traffic Analysis, Flow Duration Prediction, Threat Intelligence Explorer, retraining, and reporting consume this shared context; they do not create independent upload controls or silently reload a different dataset. Changing the central scope clears prior in-memory results and reports that they must be regenerated. Full-dataset rows, investigation-scope rows, source files, filter, and state revision are available as investigation metadata.

Phase 2B model outputs include binary and multiclass accuracy, precision, recall, weighted/macro F1, per-class reports, confusion matrices, class-count and rare-class metadata, plus global and selected-record feature explanations. Flow Duration regression explicitly removes `Flow Duration` from its input schema and reports MAE, MSE, RMSE and R². Confidence is shown only for classifiers that expose probability estimates; regression predictions do not receive fabricated confidence values.

The Threat Intelligence Explorer is a local NetworkX evidence graph. Its controls independently bound records processed, relationships constructed, nodes/relationships rendered, findings displayed and paths returned. Analysts can filter attack categories, node types and relationship types, choose evidence and recommendation inclusion, select a flow, inspect connected evidence, and view graph composition, feature-frequency, category and relationship summaries. The graph uses only `NetworkFlow`, `AttackCategory`, `TrafficFeature` and `SecurityRecommendation` entities. It does not fabricate IPs, endpoints, protocols, timestamps or topology paths; Neo4j is optional.

Investigation reporting is state-aware. Run the desired analyses for the current Dataset Workspace scope, then use Overview → Investigation reporting to preview and generate either the analytical PDF, machine-readable CSV/JSON/GraphML exports, or both. The PDF contains an executive summary, scope/methodology, interpreted traffic and duration findings, graph evidence, recommendations, and limitations. Detailed rows and graph structures remain in supporting exports. Scope changes invalidate in-memory results and prevent stale reports from being presented as current.

The final Colab validation status and a reproducible fresh-runtime checklist are in [docs/COLAB_VALIDATION.md](docs/COLAB_VALIDATION.md). A hosted fresh Colab runtime was not available in this environment, so Drive mounting, Colab Secrets and public share-link startup remain documented validation steps rather than claimed executions.

The Threat Intelligence Explorer also provides optional Neo4j controls for connection testing, current-scope synchronization and selected-flow retrieval. Neo4j uses `NEO4J_URI`, `NEO4J_USERNAME`, `NEO4J_PASSWORD` and optional `NEO4J_DATABASE` from secure environment/Colab Secrets. NetworkX remains the independent local graph engine. Live Neo4j testing in the audit environment was unavailable because the configured hosted address failed DNS resolution; see [docs/FINAL_ACCEPTANCE_AUDIT.md](docs/FINAL_ACCEPTANCE_AUDIT.md) for the exact status and controlled-test distinction.

The PDF investigation report uses an A4 editorial layout with embedded Arial/DejaVu fallback fonts, INTRASEC navy/crimson/teal styling, a cover page, executive summary, methodology, interpreted findings, evidence graph, recommendations, limitations and conclusion. Charts are regenerated for the report on a light analytical canvas; raw rows remain in the supporting exports.

## Local development

Python 3.10+ is recommended. Install `requirements.txt`, set `INTRASEC_STORAGE_ROOT` to a writable data directory, and run:

```bash
python -m pip install -r requirements.txt
python -c "from intrasec.interface import launch_app; launch_app(share=False)"
```

Colab is the primary execution target. Local development does not change the notebook's Drive-first persistence model.
