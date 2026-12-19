# Google Colab validation record

## What was verified locally

- Notebook JSON parses as nbformat 4 with nine cells.
- The setup cell detects Colab, configures the repository path, mounts Drive when running in Colab, separates persistent Drive storage from runtime storage, installs `requirements.txt`, configures imports, displays package versions and initializes logging.
- The application imports successfully with the listed requirements.
- The complete four-tab Gradio application builds successfully.
- The actual CICIDS2017 compact sample was loaded into a centralized scope, models were trained explicitly, inference ran, NetworkX graph evidence rendered, and the PDF plus CSV/JSON/GraphML exports were generated.

## What could not be claimed

This environment cannot create a fresh hosted Google Colab runtime, so a live Drive mount, Colab share link, Colab Secrets access and a fresh-runtime install were not independently executed here. Those steps remain reproducible by running `INTRASEC_Sprint1.ipynb` from top to bottom.

## Fresh Colab validation procedure

1. Open `INTRASEC_Sprint1.ipynb` in Google Colab.
2. Set `REPO_URL` to the repository clone URL, or place the notebook beside the repository files.
3. Run the initialization cell and confirm that Drive is mounted at `MyDrive/INTRASEC`.
4. Place CICIDS2017 CSV files in `MyDrive/INTRASEC/raw`, or enable the explicit upload option in the initial setup cell.
5. Run initial setup once to create versioned model artifacts.
6. On later sessions, skip initial training and run normal startup; it loads saved artifacts and does not retrain.
7. In Overview → Dataset Workspace, load the dataset once and select the investigation scope.
8. Run Traffic Analysis, Flow Duration Prediction and Threat Intelligence Explorer using that scope.
9. Generate the PDF or supporting exports from the Overview reporting panel.
10. If Neo4j is required, add `NEO4J_URI`, `NEO4J_USERNAME` and `NEO4J_PASSWORD` through Colab Secrets. Local NetworkX graph functionality does not depend on Neo4j.

The notebook does not download or fabricate CICIDS2017 data and does not print credentials.
