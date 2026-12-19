"""INTRASEC Sprint 1 investigation interface."""
from pathlib import Path
from datetime import datetime, timezone
import json, logging, shutil
import pandas as pd
import gradio as gr
import matplotlib.pyplot as plt
from collections import Counter
from .config import StoragePaths
from .data import discover_csvs, load_csv_files, clean_features, validate_feature_schema
from .models import train_classifiers, train_binary_classifier, train_duration_regressors, predict, explain_prediction, feature_importance
from .graph import build_local_graph, export_graphml, connect_from_environment, render_local_graph, sync_local_graph, neo4j_evidence_statistics, retrieve_flow_evidence, neo4j_settings
from .reporting import create_pdf_report, export_evaluation_charts, create_investigation_report_redesigned, export_investigation_bundle
from .state import STATE

LOG = logging.getLogger(__name__)
PATHS = StoragePaths.from_environment().ensure()
CSS = """
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap');
:root { --bg:#0B0F19; --panel:#151D2B; --card:#1C2738; --border:#2A3548; --text:#F1F5F9; --muted:#94A3B8; --red:#DC2626; }
body,.gradio-container{background:var(--bg)!important;color:var(--text)!important;font-family:Inter,sans-serif!important}.gradio-container{max-width:1600px!important}
.main-title{font-size:28px;font-weight:700}.sub-title{color:var(--muted);font-size:13px}.panel{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px}
.brand{border-bottom:1px solid var(--border);padding:8px 6px 18px;margin-bottom:12px}.brand-mark{color:var(--red);font-weight:800;letter-spacing:2px;font-size:20px}.brand-caption{font-size:11px;letter-spacing:1.4px;color:var(--muted);text-transform:uppercase}
.metric{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:14px 16px;min-height:78px}.metric-label{color:var(--muted);font-size:12px}.metric-value{font-size:23px;font-weight:700;margin-top:6px}.help{color:var(--muted);font-size:13px;line-height:1.5}button.primary{background:var(--red)!important;border-color:var(--red)!important}footer{display:none!important}
"""

def _metric(label, value):
    return f'<div class="metric"><div class="metric-label">{label}</div><div class="metric-value">{value}</div></div>'

def _importance_figure(bundle, title):
    if not bundle:
        return None
    values = feature_importance(bundle, top_n=12)
    if values.empty:
        return None
    fig, ax = plt.subplots(figsize=(9, 4), facecolor="#0B0F19")
    ax.set_facecolor("#151D2B")
    view = values.sort_values("importance")
    ax.barh(view["feature"].astype(str), view["importance"], color="#DC2626")
    ax.set_title(title, color="#F1F5F9")
    ax.tick_params(colors="#94A3B8", labelsize=8)
    for spine in ax.spines.values(): spine.set_color("#2A3548")
    fig.tight_layout()
    return fig

def _regression_figure(actual, predicted):
    if actual is None or predicted is None or len(actual) == 0:
        return None
    fig, ax = plt.subplots(figsize=(8, 4), facecolor="#0B0F19")
    ax.set_facecolor("#151D2B")
    ax.scatter(actual, predicted, s=12, alpha=.45, color="#38BDF8")
    lo, hi = min(actual), max(actual)
    ax.plot([lo, hi], [lo, hi], color="#EF4444", linestyle="--", linewidth=1)
    ax.set_xlabel("Observed Flow Duration", color="#F1F5F9")
    ax.set_ylabel("Predicted Flow Duration", color="#F1F5F9")
    ax.set_title("Observed versus predicted Flow Duration", color="#F1F5F9")
    ax.tick_params(colors="#94A3B8")
    fig.tight_layout()
    return fig

def _graph_supporting_figure(local_graph):
    """Create compact evidence summaries from the constructed local graph."""
    graph = local_graph.graph
    fig, axes = plt.subplots(2, 2, figsize=(12, 7), facecolor="#0B0F19")
    palette = {"NetworkFlow":"#38BDF8", "AttackCategory":"#EF4444", "TrafficFeature":"#F59E0B", "SecurityRecommendation":"#22C55E"}
    for ax in axes.ravel():
        ax.set_facecolor("#151D2B")
        ax.tick_params(colors="#94A3B8", labelsize=8)
        for spine in ax.spines.values(): spine.set_color("#2A3548")
    node_counts = Counter(d.get("entity_type", "Unknown") for _, d in graph.nodes(data=True))
    axes[0,0].bar(node_counts.keys(), node_counts.values(), color=[palette.get(k,"#94A3B8") for k in node_counts])
    axes[0,0].set_title("Graph composition", color="#F1F5F9"); axes[0,0].tick_params(axis="x", rotation=25)
    categories = Counter(d.get("name", "Unknown") for _, d in graph.nodes(data=True) if d.get("entity_type") == "AttackCategory")
    axes[0,1].bar(categories.keys(), categories.values(), color="#EF4444")
    axes[0,1].set_title("Attack-category nodes", color="#F1F5F9"); axes[0,1].tick_params(axis="x", rotation=35)
    features = Counter(d.get("name", "Unknown") for _, d in graph.nodes(data=True) if d.get("entity_type") == "TrafficFeature")
    top_features = dict(features.most_common(10))
    axes[1,0].barh(list(top_features)[::-1], list(top_features.values())[::-1], color="#F59E0B")
    axes[1,0].set_title("Feature evidence frequency", color="#F1F5F9")
    relationships = Counter(d.get("relationship", "Unknown") for _, _, d in graph.edges(data=True))
    axes[1,1].bar(relationships.keys(), relationships.values(), color="#22C55E")
    axes[1,1].set_title("Relationship statistics", color="#F1F5F9"); axes[1,1].tick_params(axis="x", rotation=30)
    fig.tight_layout()
    return fig

def _paths(root=None):
    global PATHS
    if root: PATHS = StoragePaths.from_environment(root=root).ensure()
    return PATHS

def _files(files):
    if not files: return []
    if isinstance(files,(str,Path)): files=[files]
    return [f if isinstance(f,Path) else Path(f.name if hasattr(f,"name") else f) for f in files]

def _copy_uploads(files):
    saved=[]
    for source in _files(files):
        if source.suffix.lower() != ".csv": continue
        destination=PATHS.raw/source.name
        if source.resolve()!=destination.resolve(): shutil.copy2(source,destination)
        saved.append(destination)
    return saved

def _load(files=None, limit=None):
    # Dataset Workspace is the only normal dataset entry point.  Analytical
    # tabs consume the selected scope, never a fresh or truncated reload.
    if not files and STATE.scope_frame is not None:
        return STATE.scope_frame.head(limit).copy() if limit else STATE.scope_frame.copy()
    if not files and STATE.full_frame is not None:
        return STATE.full_frame.head(limit).copy() if limit else STATE.full_frame.copy()
    paths=_copy_uploads(files) if files else discover_csvs(PATHS.raw)
    if not paths: raise FileNotFoundError(f"No CSV found. Upload a compatible flow CSV or place one in {PATHS.raw}.")
    return load_csv_files(paths,chunksize=50_000,limit_per_file=limit)

def dataset_workspace(files, scope_limit=None, label_filter="All labels", root=None):
    """The single dataset entry point shared by every analytical module."""
    _paths(root)
    try:
        paths = _copy_uploads(files) if files else discover_csvs(PATHS.raw)
        if not paths:
            raise FileNotFoundError(f"No CSV found. Upload a compatible flow CSV or place one in {PATHS.raw}.")
        frame = load_csv_files(paths, chunksize=50_000)
        STATE.set_dataset(frame, source_files=paths, scope_limit=scope_limit, label_filter=label_filter)
        stats = [["Full dataset rows", len(STATE.full_frame)], ["Investigation scope rows", STATE.scope_rows],
                 ["Columns", len(frame.columns)], ["Label filter", STATE.label_filter],
                 ["Scope limit", STATE.scope_limit or "All filtered rows"], ["Storage", str(PATHS.raw)]]
        preview = STATE.scope_frame.head(20)
        labels = frame["Label"].astype(str).value_counts().rename_axis("Label").reset_index(name="Rows") if "Label" in frame else pd.DataFrame()
        return preview, stats, labels, f"Dataset ready. Full data: {len(frame):,} rows; investigation scope: {STATE.scope_rows:,} rows. All analytical tabs now use this shared scope."
    except Exception as exc:
        STATE.clear()
        return pd.DataFrame(), [], pd.DataFrame(), f"Dataset is not ready: {type(exc).__name__}: {exc}"

def update_scope(scope_limit=None, label_filter="All labels"):
    try:
        STATE.set_scope(scope_limit, label_filter)
        frame = STATE.scope_frame
        stats = [["Full dataset rows", len(STATE.full_frame)], ["Investigation scope rows", STATE.scope_rows],
                 ["Label filter", STATE.label_filter], ["Scope limit", STATE.scope_limit or "All filtered rows"]]
        return frame.head(20), stats, f"{STATE.status}. Scope revision {STATE.revision}."
    except Exception as exc:
        return pd.DataFrame(), [], f"Scope update failed: {type(exc).__name__}: {exc}"

def _bundle(name):
    artifact=PATHS.models/name
    if not artifact.exists(): return None
    try:
        import joblib
        bundle = joblib.load(artifact)
        # Phase 2B artifacts carry the validated preprocessing and metric
        # schema. Do not silently present older incomplete artifacts as final.
        return bundle if bundle.get("model_version", 0) >= 2 else None
    except Exception as exc:
        LOG.warning("Unable to load %s: %s",artifact,exc); return None

def _artifact_ready(name):
    return _bundle(name) is not None

def readiness(root=None):
    _paths(root)
    driver, database_status = connect_from_environment()
    if driver:
        driver.close()
    checks={"Binary classifier":_artifact_ready("binary_classifier.joblib"),"Attack-category classifier":_artifact_ready("network_classifier.joblib"),"Flow-duration regressor":_artifact_ready("flow_duration_regressor.joblib"),"Preprocessing pipelines":_artifact_ready("network_classifier.joblib"),"Feature schemas":_artifact_ready("network_classifier.joblib"),"Threat graph engine":True,"Persistent storage":PATHS.root.exists()}
    rows=[[name,"READY" if ready else "MISSING"] for name,ready in checks.items()]
    rows.append(["Neo4j database", "CONNECTED" if database_status.startswith("Neo4j connection verified") else "OPTIONAL / UNAVAILABLE"])
    return rows,"All core saved artifacts are available." if all(checks.values()) else "Initial setup is required for missing model artifacts. Normal startup will not train models."

def overview(root=None):
    _paths(root); rows,status=readiness(); files=discover_csvs(PATHS.raw); cls=_bundle("network_classifier.joblib"); reg=_bundle("flow_duration_regressor.joblib"); metrics=[]
    if cls: metrics.append(["Attack classifier",cls.get("name","saved"),cls.get("metrics",{}).get("accuracy","—"),cls.get("metrics",{}).get("f1_macro","—")])
    if reg: metrics.append(["Flow Duration regressor",reg.get("name","saved"),reg.get("metrics",{}).get("r2","—"),reg.get("metrics",{}).get("mae","—")])
    scope_note = f" Shared context: {STATE.scope_rows:,} investigation rows." if STATE.loaded else " No shared dataset loaded."
    return (_metric("CSV files available",len(files)),_metric("Model artifacts",sum(x[1]=="READY" for x in rows)),_metric("Storage","Persistent" if PATHS.root.exists() else "Missing"),_metric("Graph engine","NetworkX ready"),rows,metrics,status + scope_note)

def admin_train(confirmation, root=None):
    _paths(root)
    if confirmation!="I confirm retraining": return "Retraining is protected. Select the confirmation phrase first.",[],[]
    try:
        if STATE.full_frame is None:
            return "Load the dataset once through Dataset Workspace before retraining.",[],[]
        frame=STATE.full_frame.copy(); X,y=clean_features(frame); binary=train_binary_classifier(X,y,PATHS.models,reuse=False); multiclass,_=train_classifiers(X,y,PATHS.models,reuse=False); regression,_=train_duration_regressors(frame,PATHS.models,reuse=False)
        metadata={"rows":len(frame),"features":list(X.columns),"labels":sorted(str(v) for v in y.unique()),"training_mode":"explicit administrator action"}
        (PATHS.models/"training_metadata.json").write_text(json.dumps(metadata,indent=2),encoding="utf-8")
        return f"Training completed and artifacts saved to {PATHS.models}. Normal startup will load these files.",[["Binary",binary["name"],binary["metrics"]["f1_macro"]],["Attack category",multiclass["name"],multiclass["metrics"]["f1_macro"]],["Flow Duration",regression["name"],regression["metrics"]["r2"]]],[["rows",len(frame)],["labels",y.nunique()],["numeric features",X.shape[1]]]
    except Exception as exc:
        LOG.exception("Explicit retraining failed"); return f"Training failed: {type(exc).__name__}: {exc}",[],[]

def analyze_traffic(selected_row=0):
    binary=_bundle("binary_classifier.joblib"); multiclass=_bundle("network_classifier.joblib")
    if not binary or not multiclass: return pd.DataFrame(),[],"Saved models are missing. Use explicit administrator training.",None,None,None
    try:
        if STATE.scope_frame is None: return pd.DataFrame(),[],"Load a dataset in Overview → Dataset Workspace first.",None,None,None
        frame=STATE.scope_frame.copy(); X,observed=clean_features(frame) if "Label" in frame else (frame.apply(pd.to_numeric,errors="coerce"),None); report=validate_feature_schema(frame,multiclass["features"])
        if not report["compatible"]: return pd.DataFrame(),[],f"Incompatible CSV. Missing features: {report['missing'][:12]}",None,None,None
        binary_pred,binary_conf=predict(binary,X); attack_pred,attack_conf=predict(multiclass,X); result=frame.copy(); result["Observed Label"]=result["Label"] if "Label" in result else "Unavailable"; result["Binary Prediction"]=binary_pred; result["Attack Category Prediction"]=attack_pred; result["Confidence"]=attack_conf if attack_conf is not None else "Unavailable"; result["Review Priority"]=result["Binary Prediction"].map(lambda x:"Review" if str(x).upper()=="MALICIOUS" else "Routine")
        output=PATHS.results/"traffic_analysis_results.csv"; result.to_csv(output,index=False)
        selected=max(0,min(int(selected_row),len(X)-1))
        bm=binary.get("metrics",{}); cm=multiclass.get("metrics",{})
        summary=[["Scope rows",len(result)],["Benign predictions",int((pd.Series(binary_pred).astype(str).str.upper()=="BENIGN").sum())],["Malicious predictions",int((pd.Series(binary_pred).astype(str).str.upper()=="MALICIOUS").sum())],["Observed labels","Available" if observed is not None else "Unavailable"],["Binary accuracy",bm.get("accuracy","Unavailable")],["Binary precision (macro)",bm.get("precision_macro","Unavailable")],["Binary recall (macro)",bm.get("recall_macro","Unavailable")],["Binary macro F1",bm.get("f1_macro","Unavailable")],["Attack accuracy",cm.get("accuracy","Unavailable")],["Attack precision (macro)",cm.get("precision_macro","Unavailable")],["Attack recall (macro)",cm.get("recall_macro","Unavailable")],["Attack macro F1",cm.get("f1_macro","Unavailable")],["Rare training classes",multiclass.get("rare_classes",[]) or "None recorded"],["Attack confusion matrix",cm.get("confusion_matrix","Unavailable")]]
        explanation={"binary": explain_prediction(binary,X,row_index=selected), "attack_category": explain_prediction(multiclass,X,row_index=selected), "selected_record_index": selected, "observed_label": str(frame.iloc[selected].get("Label", "Unavailable")), "note": "Predictions are model outputs; feature values are evidence for review, not causal proof."}
        figure=_importance_figure(multiclass,"Global attack-category feature importance")
        chart_path=PATHS.visualizations/"current_attack_feature_importance.png"
        if figure is not None: figure.savefig(chart_path,dpi=140,bbox_inches="tight")
        STATE.results["traffic"]={"revision":STATE.revision,"frame":result,"rows":len(result),"benign":int((pd.Series(binary_pred).astype(str).str.upper()=="BENIGN").sum()),"malicious":int((pd.Series(binary_pred).astype(str).str.upper()=="MALICIOUS").sum()),"categories":pd.Series(attack_pred).astype(str).value_counts().to_dict(),"suspicious_count":int((pd.Series(binary_pred).astype(str).str.upper()=="MALICIOUS").sum()),"metrics":multiclass.get("metrics",{}),"binary_metrics":binary.get("metrics",{}),"feature_importance":feature_importance(multiclass, top_n=12).to_dict(orient="records"),"feature_importance_chart":str(chart_path),"model_name":multiclass.get("name","unknown")}
        return result.head(1000),summary,f"Analysed shared scope of {len(result):,} records. Predictions are model outputs and require review.",explanation,str(output),figure
    except Exception as exc: return pd.DataFrame(),[],f"Traffic analysis failed: {type(exc).__name__}: {exc}",None,None,None

def duration_analysis(selected_row=0):
    reg=_bundle("flow_duration_regressor.joblib")
    if not reg: return pd.DataFrame(),[],"Saved regressor is missing. Use explicit administrator training.",None,None,None
    try:
        if STATE.scope_frame is None: return pd.DataFrame(),[],"Load a dataset in Overview → Dataset Workspace first.",None,None,None
        frame=STATE.scope_frame.copy(); features=frame.drop(columns=["Label","Flow Duration","Source File"],errors="ignore"); report=validate_feature_schema(frame,reg["features"],target_columns=("Label","Flow Duration"))
        if not report["compatible"]: return pd.DataFrame(),[],f"Incompatible CSV. Missing features: {report['missing'][:12]}",None,None,None
        predicted,_=predict(reg,features); result=frame.copy(); result["Predicted Flow Duration"]=predicted
        if "Flow Duration" in result: result["Duration Error"]=pd.to_numeric(result["Flow Duration"],errors="coerce")-result["Predicted Flow Duration"]
        output=PATHS.results/"flow_duration_analysis.csv"; result.to_csv(output,index=False); m=reg.get("metrics",{}); summary=[["Scope rows",len(result)],["Units","CICIDS2017 Flow Duration units"],["Actual duration","Available" if "Flow Duration" in frame else "Unavailable"],["MAE",m.get("mae","Unavailable")],["MSE",m.get("mse","Unavailable")],["RMSE",m.get("rmse","Unavailable")],["R²",m.get("r2","Unavailable")],["Saved output",str(output)]]; row=result.iloc[[max(0,min(int(selected_row),len(result)-1))]]
        actual=pd.to_numeric(frame["Flow Duration"],errors="coerce").tolist() if "Flow Duration" in frame else None
        figure=_regression_figure(actual, predicted)
        chart_path=PATHS.visualizations/"current_duration_prediction.png"
        if figure is not None: figure.savefig(chart_path,dpi=140,bbox_inches="tight")
        STATE.results["regression"]={"revision":STATE.revision,"frame":result,"rows":len(result),"metrics":reg.get("metrics",{}),"chart":str(chart_path),"model_name":reg.get("name","unknown")}
        return result.head(1000),summary,"Predictions estimate flow duration. Error is shown only when observed duration is present; the target is excluded from regression inputs.",row.to_dict(orient="records")[0],str(output),figure
    except Exception as exc: return pd.DataFrame(),[],f"Flow Duration analysis failed: {type(exc).__name__}: {exc}",None,None,None

def _values(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if item]
    return [item.strip() for item in str(value).split(",") if item.strip()]

def graph_analysis(attack_filter=None, flow_id=None, record_limit=5000, constructed_edges=20000,
                   rendered_nodes=80, rendered_edges=160, relationship_filter=None,
                   node_filter=None, max_depth=3, max_paths=30, include_features=True,
                   include_recommendations=True, finding_limit=100):
    try:
        if STATE.scope_frame is None: return None,[],[],[],{},None,"Load a dataset in Overview → Dataset Workspace first."
        record_limit=max(1, int(record_limit or 1)); constructed_edges=max(1, int(constructed_edges or 1))
        rendered_nodes=max(1, int(rendered_nodes or 1)); rendered_edges=max(1, int(rendered_edges or 1))
        max_depth=max(1, int(max_depth or 1)); max_paths=max(1, int(max_paths or 1)); finding_limit=max(1, int(finding_limit or 1))
        frame=STATE.scope_frame.head(record_limit).copy(); multiclass=_bundle("network_classifier.joblib"); preds=None
        if multiclass:
            X,_=clean_features(frame) if "Label" in frame else (frame.apply(pd.to_numeric,errors="coerce"),None)
            if validate_feature_schema(frame,multiclass["features"])["compatible"]: preds,_=predict(multiclass,X)
        local=build_local_graph(frame,predictions=preds,limit=len(frame),include_features=bool(include_features),include_recommendations=bool(include_recommendations),max_edges=constructed_edges)
        attack_filter=str(attack_filter or "").strip()
        rows=local.query(attack=attack_filter or None)
        rows=rows[:finding_limit]
        selected=flow_id or (rows[0]["flow"] if rows else "flow_0")
        relationship_types=_values(relationship_filter)
        node_types=_values(node_filter)
        view=local.filtered(relationship_types=relationship_types,node_types=node_types)
        render_view=local.filtered(relationship_types=relationship_types,node_types=node_types,max_nodes=rendered_nodes,max_edges=rendered_edges)
        paths=view.investigate(selected,hops=max_depth,max_paths=max_paths)
        graph_path=export_graphml(frame,PATHS.graphs/"investigation_graph.graphml",limit=len(frame),predictions=preds,include_features=bool(include_features),include_recommendations=bool(include_recommendations))
        figure=render_local_graph(local,selected_flow=selected,max_nodes=rendered_nodes,max_edges=rendered_edges,relationship_types=relationship_types,node_types=node_types)
        graph_evidence_chart=PATHS.visualizations/"current_graph_evidence.png"; figure.savefig(graph_evidence_chart,dpi=140,bbox_inches="tight")
        details=view.node_details(selected)
        stats=local.stats(); view_stats=render_view.stats()
        support=_graph_supporting_figure(local)
        graph_chart=PATHS.visualizations/"current_graph_summary.png"; support.savefig(graph_chart,dpi=140,bbox_inches="tight")
        recommendations={item.get("prediction"):item.get("recommendation") for item in rows if item.get("prediction")}
        STATE.results["graph"]={"revision":STATE.revision,"local":local,"findings":rows,"paths":paths,"nodes":stats["nodes"],"relationships":stats["relationships"],"recommendations":recommendations,"chart":str(graph_chart),"evidence_chart":str(graph_evidence_chart),"processed_rows":len(frame)}
        stat_rows=[["Investigation scope rows",len(STATE.scope_frame)],["Graph records processed",len(frame)],["Constructed nodes",stats["nodes"]],["Constructed relationships",stats["relationships"]],["Visible nodes",view_stats["nodes"]],["Visible relationships",view_stats["relationships"]],["Findings displayed",len(rows)],["Paths returned",len(paths)],["Selected flow",selected],["Node filters",node_types or "All supported types"],["Relationship filters",relationship_types or "All supported relationships"],["Neo4j","Optional; local NetworkX active"],["GraphML",str(graph_path)]]
        status=f"Built an evidence graph from {len(frame):,} records in the shared scope. Display limits affect visualization only; no endpoints or unsupported topology were created. Selected {selected}."
        return figure,stat_rows,rows,paths,details,support,status
    except Exception as exc: return None,[],[],[],{},None,f"Threat graph unavailable: {type(exc).__name__}: {exc}"


def neo4j_test_connection():
    driver, status = connect_from_environment()
    if driver:
        try:
            stats = neo4j_evidence_statistics(driver)
            return f"{status} Local graph and database-backed graph are separate; no synchronization was performed.", [["Database", neo4j_settings().get("database", "neo4j")], ["Persisted nodes", sum(stats["nodes"].values())], ["Persisted relationships", sum(stats["relationships"].values())]]
        finally:
            driver.close()
    return status, [["Database", neo4j_settings().get("database", "neo4j")], ["Persisted nodes", "Unavailable"], ["Persisted relationships", "Unavailable"]]


def neo4j_sync_current():
    graph_result = STATE.results.get("graph")
    if not graph_result or graph_result.get("revision") != STATE.revision:
        return "Synchronize blocked: build the evidence graph for the current investigation scope first.", []
    driver, status = connect_from_environment()
    if not driver:
        return status, []
    investigation_id = f"INTRASEC-{STATE.revision:04d}"
    try:
        result = sync_local_graph(driver, graph_result["local"], investigation_id)
        graph_result["neo4j"] = {"status": "synchronized", "investigation_id": investigation_id, **result}
        stats = neo4j_evidence_statistics(driver, investigation_id)
        return f"Neo4j synchronization succeeded for {investigation_id}: {result['nodes']} nodes and {result['relationships']} relationships persisted.", [["Investigation", investigation_id], ["Nodes written", result["nodes"]], ["Relationships written", result["relationships"]], ["Read-back nodes", sum(stats["nodes"].values())], ["Read-back relationships", sum(stats["relationships"].values())]]
    except Exception as exc:
        return f"Neo4j synchronization failed: {type(exc).__name__}: {str(exc).split('password')[0].strip()}", []
    finally:
        driver.close()


def neo4j_retrieve_selected(flow_id):
    graph_result = STATE.results.get("graph")
    if not graph_result or graph_result.get("revision") != STATE.revision:
        return {"message": "Build the current evidence graph before retrieving persisted evidence."}, "No current graph investigation is available."
    investigation_id = graph_result.get("neo4j", {}).get("investigation_id")
    if not investigation_id:
        return {"message": "This investigation has not been synchronized to Neo4j."}, "No Neo4j synchronization is recorded for the current scope."
    driver, status = connect_from_environment()
    if not driver:
        return {"message": status}, status
    try:
        rows = retrieve_flow_evidence(driver, str(flow_id or "flow_0"), investigation_id)
        return {"investigation_id": investigation_id, "flow": flow_id, "persisted_evidence": rows}, f"Retrieved {len(rows)} persisted evidence relationship(s) from Neo4j."
    except Exception as exc:
        return {"message": f"Neo4j retrieval failed: {type(exc).__name__}: {str(exc).split('password')[0].strip()}"}, "Neo4j retrieval failed."
    finally:
        driver.close()

def _report_context():
    current=STATE.revision
    valid={name:value for name,value in STATE.results.items() if value.get("revision")==current}
    source=STATE.source_files[0] if STATE.source_files else "Configured Drive dataset"
    metadata={"reference":f"INTRASEC-{current:04d}","generated_at":datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),"dataset_name":Path(source).name,"source":source,"status":"Current investigation scope; analyst review required"}
    traffic=valid.get("traffic",{}).copy(); regression=valid.get("regression",{}).copy(); graph=valid.get("graph",{}).copy(); metadata["neo4j_status"] = graph.get("neo4j", {}).get("status", "not synchronized; local NetworkX evidence")
    return {"metadata":metadata,"scope":STATE.scope_metadata(),"traffic":traffic,"regression":regression,"graph":graph}, valid

def make_report(report_type="PDF report"):
    try:
        context,valid=_report_context()
        if not valid:
            return "## No current investigation results\nRun Traffic Analysis, Flow Duration Prediction or Threat Intelligence Explorer for the current scope before generating a report.",[],"Report not generated: no current-scope analysis results are available."
        if any(item.get("revision")!=STATE.revision for item in STATE.results.values()):
            return "## Results require regeneration\nThe investigation scope changed. Re-run the relevant analyses before exporting.",[],"Report blocked because stale results were detected."
        files=[]
        if report_type in {"PDF report","PDF + supporting exports"}:
            path=create_investigation_report_redesigned(context,PATHS.reports/"intrasec_investigation_report.pdf"); files.append(path)
        if report_type in {"Supporting CSV/JSON/GraphML exports","PDF + supporting exports"}:
            files.extend(export_investigation_bundle(context,PATHS.results/"investigation_exports"))
        preview=(f"### Current investigation report\n\n- **Reference:** {context['metadata']['reference']}\n- **Dataset:** {context['metadata']['dataset_name']}\n- **Full rows:** {context['scope']['full_dataset_rows']:,}\n- **Investigated rows:** {context['scope']['investigation_scope_rows']:,}\n- **Sections available:** {', '.join(valid.keys())}\n- **Scope revision:** {STATE.revision}\n\nPredictions remain distinct from observed labels. The PDF is analytical; supporting files preserve machine-readable detail.")
        return preview, [str(p) for p in files], f"Generated {len(files)} file(s) for the current investigation scope."
    except Exception as exc:
        LOG.exception("Report generation failed")
        return "## Report generation failed",[],f"Report generation failed: {type(exc).__name__}: {exc}"

def build_app():
    from packaging.version import Version
    block_args={"title":"INTRASEC | Network Threat Analysis"}
    if Version(gr.__version__).major < 6: block_args.update(css=CSS, theme=gr.themes.Base())
    with gr.Blocks(**block_args) as app:
        gr.Markdown("<div class='main-title'>INTRASEC</div><div class='sub-title'>Offline network-flow threat analysis and investigation platform</div>")
        with gr.Row():
            with gr.Column(scale=1,min_width=210,elem_classes=["panel"]):
                gr.HTML("<div class='brand'><div class='brand-mark'>INTRASEC</div><div class='brand-caption'>Network Intelligence</div></div>")
                gr.Markdown("**Investigation workflow**\n\nTraffic records → Classification → Explanation → Flow analysis → Threat intelligence → Report")
                storage=gr.Textbox(label="Persistent storage root",value=str(PATHS.root),info="Drive-backed folder in Colab"); refresh=gr.Button("Refresh readiness")
                gr.Markdown("<div class='help'>Normal startup loads saved artifacts. Training is available only through the explicit administrator action on Overview.</div>")
            with gr.Column(scale=5,min_width=650):
                with gr.Tabs():
                    with gr.Tab("Overview"):
                        gr.Markdown("## Understand the environment\nINTRASEC analyses supplied network-flow records using saved machine-learning pipelines, readable explanations and a threat-intelligence graph. It does not monitor live traffic or block connections.")
                        with gr.Row(): card_files=gr.HTML(_metric("CSV files available","—")); card_models=gr.HTML(_metric("Model artifacts","—")); card_storage=gr.HTML(_metric("Storage","—")); card_graph=gr.HTML(_metric("Graph engine","—"))
                        readiness_table=gr.Dataframe(headers=["Capability","Status"],label="System readiness",interactive=False); evaluation_table=gr.Dataframe(headers=["Model","Selected algorithm","Primary metric","Secondary metric"],label="Verified evaluation",interactive=False); overview_status=gr.Markdown()
                        with gr.Accordion("Dataset Workspace", open=True):
                            gr.Markdown("Upload or select the shared dataset here. This is the only normal dataset entry point. Select the investigation scope once; all analytical tabs reuse it.")
                            dataset_files=gr.File(label="CICIDS2017 or compatible flow CSV",file_count="multiple",file_types=[".csv"],type="filepath")
                            with gr.Row():
                                scope_limit=gr.Number(label="Investigation scope rows",value=5000,precision=0,minimum=1,info="Full dataset remains loaded; this controls the shared working scope.")
                                scope_label=gr.Textbox(label="Label filter",value="All labels",info="Use All labels or an exact CICIDS2017 label.")
                            dataset_button=gr.Button("Load dataset and set shared scope",variant="primary"); scope_button=gr.Button("Update shared scope"); dataset_status=gr.Markdown(); dataset_preview=gr.Dataframe(label="Shared investigation-scope preview",interactive=False); dataset_stats=gr.Dataframe(headers=["Item","Value"],interactive=False); dataset_labels=gr.Dataframe(label="Full-dataset label distribution",interactive=False)
                        with gr.Accordion("Administrator Panel", open=False):
                            gr.Markdown("Training is explicit and administrative. Retraining uses the full dataset already loaded in Dataset Workspace; it does not create a second upload workflow."); confirm=gr.Dropdown(["I confirm retraining"],label="Explicit confirmation"); train_button=gr.Button("Run initial setup / retrain",variant="primary"); train_status=gr.Markdown(); train_table=gr.Dataframe(headers=["Task","Algorithm","Selection metric"],interactive=False); train_data=gr.Dataframe(headers=["Item","Value"],interactive=False)
                        gr.Markdown("### Investigation reporting\nReports use only analyses generated for the current centralized investigation scope. The PDF is an interpreted investigation report; supporting exports contain machine-readable detail.")
                        report_type=gr.Dropdown(["PDF report","Supporting CSV/JSON/GraphML exports","PDF + supporting exports"],value="PDF report",label="Export type")
                        report_button=gr.Button("Preview and generate current investigation",variant="primary"); report_preview=gr.Markdown(); report_file=gr.File(label="Generated files",file_count="multiple"); report_status=gr.Markdown()
                    with gr.Tab("Traffic Analysis"):
                        gr.Markdown("## Examine the shared dataset\n**Purpose** Identify potentially malicious records. **Input** The dataset loaded in Overview → Dataset Workspace. **Process** Validate the saved schema, apply saved preprocessing and classify. **Output** Binary status, attack category, confidence and record-level explanations."); traffic_row=gr.Number(label="Record to explain",value=0,precision=0); traffic_button=gr.Button("Analyse shared dataset with saved models",variant="primary"); traffic_status=gr.Markdown(); traffic_summary=gr.Dataframe(headers=["Finding","Value"],interactive=False); traffic_results=gr.Dataframe(label="Record-level analysis",interactive=False); traffic_explanation=gr.JSON(label="Individual prediction explanation with selected feature values"); traffic_importance=gr.Plot(label="Global feature importance"); traffic_download=gr.File(label="CSV export"); gr.Markdown("Observed labels remain separate from predictions. Without a Label column, results are inference only.")
                    with gr.Tab("Flow Duration Prediction"):
                        gr.Markdown("## Estimate flow behaviour\n**Purpose** Examine how long flows last. **Input** The dataset loaded in Overview → Dataset Workspace. **Process** Apply the saved regression pipeline. **Output** Predicted duration, observed duration when available, errors and exports."); duration_row=gr.Number(label="Record to inspect",value=0,precision=0); duration_button=gr.Button("Predict Flow Duration with saved model",variant="primary"); duration_status=gr.Markdown(); duration_summary=gr.Dataframe(headers=["Finding","Value"],interactive=False); duration_results=gr.Dataframe(label="Duration results",interactive=False); duration_detail=gr.JSON(label="Selected record"); duration_plot=gr.Plot(label="Observed versus predicted duration"); duration_download=gr.File(label="CSV export"); gr.Markdown("MAE, MSE, RMSE and R² describe different aspects of regression error.")
                    with gr.Tab("Threat Intelligence Explorer"):
                        gr.Markdown("## Explore connected findings\nThis is an evidence graph built from the shared investigation scope. It connects NetworkFlow records to predicted/observed attack categories, measured traffic features and documented defensive recommendations. It is not an IP topology graph.")
                        with gr.Row():
                            graph_filter=gr.Textbox(label="Attack category filter",placeholder="e.g. DDoS or PortScan")
                            graph_flow=gr.Textbox(label="Selected finding / flow",placeholder="e.g. flow_0")
                        with gr.Row():
                            graph_records=gr.Number(label="Graph records processed",value=5000,precision=0,minimum=1)
                            graph_constructed_edges=gr.Number(label="Constructed relationship limit",value=20000,precision=0,minimum=1)
                            graph_findings_limit=gr.Number(label="Findings displayed",value=100,precision=0,minimum=1)
                        with gr.Row():
                            graph_nodes=gr.Number(label="Visible node limit",value=80,precision=0,minimum=1)
                            graph_edges=gr.Number(label="Visible relationship limit",value=160,precision=0,minimum=1)
                            graph_depth=gr.Number(label="Maximum traversal depth",value=3,precision=0,minimum=1)
                            graph_paths_limit=gr.Number(label="Maximum paths",value=30,precision=0,minimum=1)
                        with gr.Row():
                            graph_relationships=gr.CheckboxGroup(["PREDICTED_AS","EXHIBITS_FEATURE","HAS_RECOMMENDATION"],label="Relationship types",info="Leave empty for all supported relationships")
                            graph_nodes_filter=gr.CheckboxGroup(["NetworkFlow","AttackCategory","TrafficFeature","SecurityRecommendation"],label="Node types",info="Leave empty for all supported entities")
                        with gr.Row():
                            graph_features=gr.Checkbox(label="Include feature evidence",value=True)
                            graph_recommendations=gr.Checkbox(label="Include security recommendations",value=True)
                        graph_button=gr.Button("Build and explore evidence graph",variant="primary"); graph_status=gr.Markdown(); graph_plot=gr.Plot(label="Rendered evidence graph"); graph_stats=gr.Dataframe(headers=["Statistic","Value"],interactive=False); graph_findings=gr.Dataframe(headers=["Flow","Record index","Prediction","Observed label","Prediction source","Recommendation"],interactive=False); graph_details=gr.JSON(label="Selected finding details and connected evidence"); graph_paths=gr.JSON(label="Multi-hop investigation paths"); graph_support=gr.Plot(label="Graph intelligence summaries"); gr.Markdown("NetworkX is the active local graph engine and does not require Neo4j. Neo4j is optional persistence only. No endpoint, protocol, timestamp or network path is invented when those fields are absent.")
                        with gr.Accordion("Optional Neo4j persistence", open=False):
                            gr.Markdown("NetworkX remains the local graph engine. These controls test or synchronize the current evidence graph only when NEO4J_URI, NEO4J_USERNAME, NEO4J_PASSWORD and optional NEO4J_DATABASE are configured securely.")
                            with gr.Row(): neo4j_test=gr.Button("Test Neo4j connection"); neo4j_sync=gr.Button("Synchronize current investigation"); neo4j_retrieve=gr.Button("Retrieve selected flow")
                            neo4j_status=gr.Markdown(); neo4j_stats=gr.Dataframe(headers=["Metric","Value"],interactive=False); neo4j_details=gr.JSON(label="Persisted Neo4j evidence")
                        gr.Markdown("NetworkX is the active local graph engine and does not require Neo4j. Neo4j status is reported separately; no endpoint, protocol, timestamp or network path is invented when those fields are absent.")
        refresh.click(overview,inputs=[storage],outputs=[card_files,card_models,card_storage,card_graph,readiness_table,evaluation_table,overview_status]); dataset_button.click(dataset_workspace,inputs=[dataset_files,scope_limit,scope_label,storage],outputs=[dataset_preview,dataset_stats,dataset_labels,dataset_status]); scope_button.click(update_scope,inputs=[scope_limit,scope_label],outputs=[dataset_preview,dataset_stats,dataset_status]); train_button.click(admin_train,inputs=[confirm,storage],outputs=[train_status,train_table,train_data]); report_button.click(make_report,inputs=[report_type],outputs=[report_preview,report_file,report_status]); traffic_button.click(analyze_traffic,inputs=[traffic_row],outputs=[traffic_results,traffic_summary,traffic_status,traffic_explanation,traffic_download,traffic_importance]); duration_button.click(duration_analysis,inputs=[duration_row],outputs=[duration_results,duration_summary,duration_status,duration_detail,duration_download,duration_plot]); graph_button.click(graph_analysis,inputs=[graph_filter,graph_flow,graph_records,graph_constructed_edges,graph_nodes,graph_edges,graph_relationships,graph_nodes_filter,graph_depth,graph_paths_limit,graph_features,graph_recommendations,graph_findings_limit],outputs=[graph_plot,graph_stats,graph_findings,graph_paths,graph_details,graph_support,graph_status]); neo4j_test.click(neo4j_test_connection,outputs=[neo4j_status,neo4j_stats]); neo4j_sync.click(neo4j_sync_current,outputs=[neo4j_status,neo4j_stats]); neo4j_retrieve.click(neo4j_retrieve_selected,inputs=[graph_flow],outputs=[neo4j_details,neo4j_status]); app.load(overview,inputs=[storage],outputs=[card_files,card_models,card_storage,card_graph,readiness_table,evaluation_table,overview_status])
    return app

def launch_app(share=True):
    from packaging.version import Version
    args={"share":share,"show_error":True}
    if Version(gr.__version__).major >= 6: args.update(css=CSS, theme=gr.themes.Base())
    return build_app().launch(**args)
