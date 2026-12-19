# INTRASEC Sprint 1 — Application User Guide

This guide explains how to use the INTRASEC Gradio application after it has been launched from Google Colab.

## 1. Open the application

After running the notebook's startup cell, Colab prints a public Gradio link. Open that link in a browser and keep the Colab runtime running while using the application.

INTRASEC has four tabs:

1. Overview
2. Traffic Analysis
3. Flow Duration Prediction
4. Threat Intelligence Explorer

The application uses one shared investigation dataset. Load or change the dataset from Overview; the other tabs use that same investigation context.

## 2. Overview — prepare an investigation

Use Overview first for every investigation.

### Dataset Workspace

1. Upload a CICIDS2017-compatible CSV, or select data already stored in Drive.
2. Set the maximum number of records for the investigation scope.
3. Optionally select an exact label filter, such as `BENIGN` or a specific attack category.
4. Click the dataset loading/apply button.
5. Confirm the status message and record counts.

The interface distinguishes the full validated dataset from the smaller investigation scope. The selected scope is shared by Traffic Analysis, Flow Duration Prediction and Threat Intelligence Explorer.

Changing the scope clears previous results because those results belong to the old selection. Run the analyses again after changing it.

### Model readiness

Overview reports whether the binary classifier, multiclass classifier and Flow Duration regressor are ready. Normal application use loads saved models and does not retrain.

### Administrator Controls

Use retraining only when deliberately updating the models. It is not required for ordinary analysis. Retraining uses the full loaded dataset rather than only the currently displayed findings.

## 3. Traffic Analysis — classify network flows

This tab classifies records in the current investigation scope.

### Run an analysis

1. Confirm the scope shown in the status area.
2. Choose the requested display/finding limit if available.
3. Click the traffic-analysis button.
4. Wait for the completion message.

### Understand the results

- **Binary classification:** model output of BENIGN or MALICIOUS.
- **Attack category:** multiclass model output, such as a CICIDS2017 category.
- **Confidence:** probability-based classifier confidence when the saved model supports it.
- **Actual label:** the label supplied by the dataset, when present.
- **Prediction:** the model's output. It is not a confirmed attack determination.
- **Metrics:** accuracy, precision, recall, weighted F1 and macro F1 when actual labels are available.
- **Confusion matrix:** comparison of actual and predicted classes.

### Explain a selected flow

Select or enter a record identifier and run the explanation action. The result shows:

- Selected feature values.
- The predicted class.
- Features that contributed most strongly to that prediction.
- The direction or importance of those contributions where supported.

Use explanations as evidence for reviewing a record, not as proof that a flow is malicious.

### Export traffic results

Use the available CSV or JSON download controls to save the predictions, metrics and explanations for the current scope.

## 4. Flow Duration Prediction — regression analysis

This tab estimates the `Flow Duration` of records in the same investigation scope.

### Run prediction

1. Confirm that the desired scope is active.
2. Click the Flow Duration prediction button.
3. Wait for the regression result.

### Read the regression output

- **Prediction table:** actual duration, predicted duration and error when actual values exist.
- **MAE:** average absolute prediction error.
- **MSE:** average squared error.
- **RMSE:** error in the same units as Flow Duration, with larger errors weighted more heavily.
- **R²:** proportion of target variation explained by the model.
- **Actual-versus-predicted chart:** checks how closely predictions follow observed values.
- **Residual chart:** shows where the model over- or under-predicts.

The model never uses `Flow Duration` as an input feature when predicting Flow Duration.

## 5. Threat Intelligence Explorer — investigate evidence relationships

This tab builds an evidence graph from the current scope and existing analysis results.

### Build the local graph

1. Run Traffic Analysis first if you want predicted categories in the graph.
2. Choose the graph record-processing limit.
3. Choose node, edge, finding and path limits independently.
4. Select attack categories, node types and relationship types if filtering is needed.
5. Choose whether to include feature evidence and security recommendations.
6. Click the graph-build/analyze button.

### What the graph contains

- `NetworkFlow` — an investigated record.
- `AttackCategory` — an observed or predicted category.
- `TrafficFeature` — a feature value used as evidence.
- `SecurityRecommendation` — a documented defensive recommendation.

Supported relationships are:

- `NetworkFlow → AttackCategory`: `PREDICTED_AS`
- `NetworkFlow → TrafficFeature`: `EXHIBITS_FEATURE`
- `AttackCategory → SecurityRecommendation`: `HAS_RECOMMENDATION`

The graph is an evidence graph. It does not fabricate IP addresses, endpoints, protocols, timestamps or network topology.

### Explore a finding

Select a flow or finding to view its connected evidence. The details area can show:

- Observed label and model prediction separately.
- Feature evidence connected to the flow.
- Related attack category.
- Related defensive recommendation.
- Bounded multi-hop paths.

The limits control how much is processed and displayed; they do not silently change the underlying dataset.

### Neo4j controls

If Neo4j credentials are configured, the tab provides:

- **Test Neo4j connection:** verifies the configured database.
- **Synchronize current investigation:** writes the current evidence graph to Neo4j.
- **Retrieve selected flow:** reads persisted evidence back through the application.
- **Statistics:** shows persisted node and relationship counts.

If Neo4j is unavailable, the local NetworkX graph remains functional.

## 6. Generate an investigation report

After running the analyses you want:

1. Return to Overview.
2. Open the reporting section.
3. Preview the investigation context.
4. Select PDF, supporting exports, or both.
5. Generate the report.

The PDF is an interpreted investigation report containing scope, methodology, classification findings, regression results, graph evidence, recommendations and limitations. CSV, JSON and GraphML files contain detailed machine-readable results.

Reports identify the investigation scope used to create them. If the central scope changes, regenerate the analyses and report.

## 7. Recommended investigation workflow

```text
Overview: load dataset and choose scope
        ↓
Traffic Analysis: classify and explain flows
        ↓
Flow Duration Prediction: evaluate duration behaviour
        ↓
Threat Intelligence Explorer: investigate evidence relationships
        ↓
Overview: generate PDF and supporting exports
```

## 8. Important interpretation rules

- A prediction is not a confirmed attack.
- Actual labels and model predictions are different fields.
- Confidence is shown only where the classifier supports probability estimates.
- Regression predictions do not receive fabricated confidence scores.
- Graph relationships are derived from actual data and model evidence.
- Changing the central dataset scope requires analysis regeneration.
- Neo4j is optional; local graph exploration does not depend on it.
