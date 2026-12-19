# INTRASEC Sprint 1 — Google Colab User Guide

This guide covers first-time setup, one-time model training, normal startup, analysis, Neo4j and report exports. INTRASEC is an offline CICIDS2017 traffic-analysis application. It does not access live network traffic and does not retrain during normal startup.

## 1. What you need

- Google Colab and Google Drive.
- The `INTRASEC_Sprint_1_v2` project folder or ZIP archive.
- The prepared `cicids2017_combined_sample.csv`, or official CICIDS2017 CSV files obtained separately from the Canadian Institute for Cybersecurity.
- Optional Neo4j Aura credentials. Neo4j is not required for local graph analysis.

The prepared compact sample is the easiest starting point. It is real CICIDS2017-derived data, not synthetic data.

## 2. Prepare Google Drive

Create `My Drive/INTRASEC/` with these folders:

```text
INTRASEC/
├── raw/
├── processed/
├── models/
├── results/
├── graphs/
├── reports/
└── visualizations/
```

Put `cicids2017_combined_sample.csv` or the original CICIDS2017 CSV files in `raw/`. Upload the project source, including `INTRASEC_Sprint1.ipynb`, `intrasec/`, `requirements.txt` and `tests/`, to Drive, or configure the notebook's `REPO_URL` cell to clone the repository. Drive is persistent; `/content` is temporary.

## 3. Open and initialize Colab

1. Open [Google Colab](https://colab.research.google.com/).
2. Choose **File → Open notebook → Google Drive** and open `INTRASEC_Sprint1.ipynb`.
3. Run cells from top to bottom with **Shift+Enter**.

The first setup cell detects Colab, installs compatible dependencies, locates or clones the source, configures imports, mounts Drive, creates storage folders, displays package versions and initializes logging. Approve the Drive authorization prompt when shown.

## 4. Optional Neo4j setup

In Colab's left **Secrets** panel, add `NEO4J_URI`, `NEO4J_USERNAME`, `NEO4J_PASSWORD` and optionally `NEO4J_DATABASE`. Enable Notebook access for each. Credentials are read without displaying the password. If Neo4j is skipped or unavailable, the local NetworkX graph remains available.

## 5. First-time model training

Training is an administrator action and is normally done once.

1. Run setup and Drive cells.
2. In **Initial setup and explicit administrator training**, set `RUN_ADMIN_TRAINING = True`.
3. Point the training CSV directory to `My Drive/INTRASEC/raw/` if required.
4. Run the training cell.

Training validates and cleans CICIDS2017 data, keeps the full dataset separate from the analyst scope, trains binary BENIGN/MALICIOUS and multiclass attack classifiers, compares bounded tree candidates, trains Flow Duration regressors, removes Flow Duration from regression inputs, and saves models, schemas, metrics and preprocessing metadata to Drive. It may take time with the original full dataset.

After completion, set `RUN_ADMIN_TRAINING = False`. Never retrain just to launch the application.

## 6. Normal startup

Normal startup uses saved Drive artifacts and does not need the training dataset.

1. Run setup and Drive mounting.
2. Leave `RUN_ADMIN_TRAINING = False`.
3. Run **Normal startup with saved artifacts**.
4. Confirm model readiness.
5. Open the printed Gradio `gradio.live` link.

If artifacts are missing, return to the deliberate training section.

## 7. The four tabs

### Overview

The central workspace. Load the dataset once, choose investigation row limits and optional label filters, inspect model readiness, generate reports and use Administrator Controls for intentional retraining. Changing the central scope invalidates stale results, so analyses must be rerun.

### Traffic Analysis

Uses the centralized scope, runs saved binary and multiclass models, shows benign/malicious counts, attack categories, classifier confidence where supported, metrics and confusion-matrix information when labels exist, and explains a selected record with feature values and contributions. Predictions are not confirmed attacks. CSV and JSON exports are available.

### Flow Duration Prediction

Uses the same scope, predicts Flow Duration, reports MAE/MSE/RMSE/R² when actual values exist, displays actual-versus-predicted and residual charts, and provides selected-record explanations. Flow Duration is excluded from its own regression inputs.

### Threat Intelligence Explorer

Builds a visible local evidence graph from actual records and model results. It uses only `NetworkFlow`, `AttackCategory`, `TrafficFeature` and `SecurityRecommendation` entities; it does not invent IP addresses, endpoints, protocols, timestamps or topology paths. Controls filter categories, node and relationship types, records, rendered nodes/edges, findings and paths. The tab also provides Neo4j connection testing, current-scope synchronization and selected-flow retrieval when Neo4j is configured.

## 8. Reports and exports

Run the desired analyses, return to **Overview**, open **Investigation Reporting**, preview the current scope, choose PDF/supporting exports/both, and generate. Outputs are saved under Drive `reports/`, `results/` and `graphs/`. The PDF contains scope, methodology, interpreted findings, regression results, graph evidence, recommendations and limitations. Detailed rows remain in CSV/JSON/GraphML exports.

## 9. Restart after a disconnect

Reopen the notebook, rerun setup and Drive mounting, leave training disabled, and run normal startup. Models, results and reports in Drive survive runtime disconnection; files only under `/content` do not.

## 10. Troubleshooting

- **Models missing:** verify Drive `models/`, or deliberately retrain.
- **Dataset missing:** put compatible CSVs in `My Drive/INTRASEC/raw/` and rerun loading.
- **CSV invalid:** keep a `Label` column for classification and `Flow Duration` for regression.
- **Neo4j unavailable:** verify all secrets, Aura status, network access and database name; local NetworkX still works.
- **Gradio link fails:** rerun the launch cell and use the new link while the runtime remains active.
- **Report blocked:** run analysis for the current scope first; regenerate after any scope change.

## 11. Ready-to-use checklist

Drive mounted; storage folders exist; saved models are ready; the four-tab link opens; one central scope can be selected; Traffic Analysis returns predictions; Flow Duration returns predictions/metrics; Threat Intelligence Explorer renders a graph; reports save to Drive; and, if configured, Neo4j reports a verified connection and synchronizes the current investigation.

For live Aura verification, run `tests/live_neo4j_acceptance.py` from a runtime with network access and the four `NEO4J_*` variables configured.
