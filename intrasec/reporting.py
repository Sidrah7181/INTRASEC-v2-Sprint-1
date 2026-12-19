"""Chart exports and compact PDF evaluation reports."""
from pathlib import Path
from datetime import datetime, timezone
import html
import json
import math
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from reportlab.platypus import Paragraph

REPORT_PALETTE = {
    "navy": "#101A2B", "slate": "#26364A", "crimson": "#B8323C", "teal": "#159C99",
    "text": "#202936", "muted": "#687586", "light": "#F4F6F9", "border": "#DCE2E9", "white": "#FFFFFF",
    "green": "#2E8B57", "amber": "#B7791F",
}


def _register_report_fonts():
    """Register embedded fonts, preferring Inter and falling back safely."""
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    candidates = [
        ("Inter", "/usr/share/fonts/truetype/inter/Inter-Regular.ttf", "/usr/share/fonts/truetype/inter/Inter-Bold.ttf", "/usr/share/fonts/truetype/inter/Inter-Italic.ttf"),
        ("DejaVuSans", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Oblique.ttf"),
        ("Arial", r"C:\Windows\Fonts\arial.ttf", r"C:\Windows\Fonts\arialbd.ttf", r"C:\Windows\Fonts\ariali.ttf"),
    ]
    for family, regular, bold, italic in candidates:
        if all(Path(item).exists() for item in (regular, bold, italic)):
            try:
                pdfmetrics.registerFont(TTFont(f"INTRASEC-{family}", regular))
                pdfmetrics.registerFont(TTFont(f"INTRASEC-{family}-Bold", bold))
                pdfmetrics.registerFont(TTFont(f"INTRASEC-{family}-Italic", italic))
                return {"regular": f"INTRASEC-{family}", "bold": f"INTRASEC-{family}-Bold", "italic": f"INTRASEC-{family}-Italic", "family": family}
            except Exception:
                continue
    return {"regular": "Helvetica", "bold": "Helvetica-Bold", "italic": "Helvetica-Oblique", "family": "Helvetica"}

PALETTE = {"bg":"#0B0F19", "panel":"#151D2B", "text":"#F1F5F9", "muted":"#94A3B8", "red":"#DC2626", "green":"#22C55E", "blue":"#38BDF8"}


def _json_default(value):
    if hasattr(value, "item"):
        return value.item()
    if hasattr(value, "tolist"):
        return value.tolist()
    return str(value)


def _fmt(value, digits=3):
    if isinstance(value, (float, int)) and not isinstance(value, bool):
        value = float(value)
        if abs(value) >= 1_000_000:
            return f"{value:.3e}"
        if abs(value) >= 10_000:
            return f"{value:,.1f}"
        return f"{value:.{digits}f}"
    return str(value)


def _make_report_charts(context, output_dir):
    """Create light-background charts specifically sized for the A4 report."""
    out = Path(output_dir); out.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.family": "DejaVu Sans", "figure.facecolor": REPORT_PALETTE["white"], "axes.facecolor": REPORT_PALETTE["white"], "axes.edgecolor": REPORT_PALETTE["border"], "axes.labelcolor": REPORT_PALETTE["text"], "text.color": REPORT_PALETTE["text"], "xtick.color": REPORT_PALETTE["muted"], "ytick.color": REPORT_PALETTE["muted"]})
    paths = {}
    traffic = context.get("traffic") or {}
    importance = pd.DataFrame(traffic.get("feature_importance", []))
    if not importance.empty and {"feature", "importance"}.issubset(importance.columns):
        fig, ax = plt.subplots(figsize=(7.2, 3.2)); view = importance.sort_values("importance").tail(10)
        ax.barh(view["feature"].astype(str), view["importance"], color=REPORT_PALETTE["crimson"])
        ax.set_title("Global attack-category feature importance", loc="left", color=REPORT_PALETTE["navy"], fontweight="bold", pad=10); ax.set_xlabel("Relative tree importance")
        ax.grid(axis="x", color=REPORT_PALETTE["border"], linewidth=.5); ax.set_axisbelow(True); fig.tight_layout(); p=out/"feature_importance.png"; fig.savefig(p,dpi=180,bbox_inches="tight"); plt.close(fig); paths["feature"] = p
    regression = context.get("regression") or {}; frame = regression.get("frame")
    if isinstance(frame, pd.DataFrame) and "Flow Duration" in frame.columns and "Predicted Flow Duration" in frame.columns:
        actual = pd.to_numeric(frame["Flow Duration"], errors="coerce"); predicted = pd.to_numeric(frame["Predicted Flow Duration"], errors="coerce"); mask=actual.notna() & predicted.notna()
        if mask.any():
            fig, ax = plt.subplots(figsize=(7.2, 3.2)); ax.scatter(actual[mask], predicted[mask], s=18, alpha=.65, color=REPORT_PALETTE["teal"], edgecolors="none"); lo,hi=float(min(actual[mask].min(),predicted[mask].min())),float(max(actual[mask].max(),predicted[mask].max())); ax.plot([lo,hi],[lo,hi],color=REPORT_PALETTE["crimson"],linestyle="--",linewidth=1.2); ax.set_title("Observed versus predicted Flow Duration", loc="left", color=REPORT_PALETTE["navy"], fontweight="bold", pad=10); ax.set_xlabel("Observed Flow Duration"); ax.set_ylabel("Predicted Flow Duration"); ax.grid(color=REPORT_PALETTE["border"],linewidth=.5); ax.set_axisbelow(True); fig.tight_layout(); p=out/"duration_comparison.png"; fig.savefig(p,dpi=180,bbox_inches="tight"); plt.close(fig); paths["regression"] = p
    graph = context.get("graph") or {}; evidence_chart = graph.get("evidence_chart")
    if evidence_chart and Path(evidence_chart).exists(): paths["graph"] = Path(evidence_chart)
    return paths


def _paragraph(text, style):
    return Paragraph(html.escape(str(text)).replace("\n", "<br/>"), style)


def _table(data, widths, colors, font="Helvetica"):
    from reportlab.platypus import Table, TableStyle, Paragraph
    from reportlab.lib.styles import ParagraphStyle
    body_style = ParagraphStyle("ReportTableBody", fontName=font, fontSize=8.5, leading=10, textColor=colors.HexColor(REPORT_PALETTE["text"]))
    header_font = f"{font}-Bold" if font != "Helvetica" else "Helvetica-Bold"
    head_style = ParagraphStyle("ReportTableHead", fontName=header_font, fontSize=8.5, leading=10, textColor=colors.white)
    wrapped = []
    for row_index, row in enumerate(data):
        style = head_style if row_index == 0 else body_style
        wrapped.append([cell if hasattr(cell, "wrap") else Paragraph(html.escape(str(cell)).replace("\n", "<br/>"), style) for cell in row])
    table = Table(wrapped, colWidths=widths, repeatRows=1, hAlign="LEFT")
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(REPORT_PALETTE["navy"])),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), .25, colors.HexColor(REPORT_PALETTE["border"])),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor(REPORT_PALETTE["white"]), colors.HexColor(REPORT_PALETTE["light"])]),
        ("TEXTCOLOR", (0, 1), (-1, -1), colors.HexColor(REPORT_PALETTE["text"])),
        ("FONTNAME", (0, 0), (-1, 0), f"{font}-Bold" if font != "Helvetica" else "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, -1), font),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5), ("LEADING", (0, 0), (-1, -1), 10),
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    return table


class _ReportCanvas:
    """Page numbering and consistent INTRASEC report footer."""
    def __init__(self, fonts):
        self.fonts = fonts

    def __call__(self, canvas, doc):
        canvas.saveState()
        canvas.setStrokeColorRGB(0.86, 0.89, 0.91)
        canvas.line(doc.leftMargin, 32, 595 - doc.rightMargin, 32)
        canvas.setFillColorRGB(0.13, 0.16, 0.22)
        canvas.setFont(self.fonts["regular"], 7.5)
        canvas.drawString(doc.leftMargin, 20, "INTRASEC  /  Network Threat Investigation and Analytical Assessment")
        canvas.drawRightString(595 - doc.rightMargin, 20, f"{doc.page:02d}")
        canvas.restoreState()


def create_investigation_report(context, output_path):
    """Create a concise analytical report from one current investigation state.

    The context is assembled by the application only after scope/revision
    validation. Raw record tables and graph identifiers remain in supporting
    exports rather than being dumped into the PDF.
    """
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, PageBreak, Image, KeepTogether
    path = Path(output_path); path.parent.mkdir(parents=True, exist_ok=True)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="CoverBrand", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=28, leading=32, textColor=colors.HexColor("#DC2626"), spaceAfter=18))
    styles.add(ParagraphStyle(name="CoverSub", parent=styles["Normal"], fontSize=14, leading=19, textColor=colors.HexColor("#334155"), spaceAfter=12))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading1"], fontSize=16, leading=20, textColor=colors.HexColor("#991B1B"), spaceBefore=14, spaceAfter=8))
    styles.add(ParagraphStyle(name="Subsection", parent=styles["Heading2"], fontSize=11, leading=14, textColor=colors.HexColor("#0F766E"), spaceBefore=8, spaceAfter=5))
    styles.add(ParagraphStyle(name="Body", parent=styles["BodyText"], fontSize=9.5, leading=13, spaceAfter=7))
    styles.add(ParagraphStyle(name="Small", parent=styles["BodyText"], fontSize=8, leading=10))
    story = []
    metadata = context.get("metadata", {})
    scope = context.get("scope", {})
    traffic = context.get("traffic") or {}
    regression = context.get("regression") or {}
    graph = context.get("graph") or {}
    story += [_paragraph("INTRASEC", styles["CoverBrand"]), _paragraph("Network Traffic Investigation Report", styles["CoverSub"]),
              Spacer(1, 20), _paragraph("Investigation reference: " + metadata.get("reference", "INTRASEC-INVESTIGATION"), styles["Body"]),
              _paragraph("Generated: " + metadata.get("generated_at", "Unavailable"), styles["Body"]),
              _paragraph("Dataset: " + metadata.get("dataset_name", "Unavailable"), styles["Body"]),
              _paragraph("Status: " + metadata.get("status", "Analytical results; review required"), styles["Body"]), Spacer(1, 35),
              _paragraph("This report communicates evidence from an offline CICIDS2017 flow investigation. Predictions are model outputs and are not confirmations of attacks.", styles["Body"]), PageBreak()]

    benign = traffic.get("benign", 0); malicious = traffic.get("malicious", 0); total = traffic.get("rows", scope.get("investigation_scope_rows", 0))
    categories = traffic.get("categories", {})
    top_categories = ", ".join(f"{k} ({v})" for k, v in list(categories.items())[:5]) or "No classification results available"
    summary = (f"The investigation processed {total:,} records from a full dataset of {scope.get('full_dataset_rows', 0):,}. "
               f"The current classification results contain {benign:,} BENIGN and {malicious:,} MALICIOUS model predictions. "
               f"The most represented predicted categories were {top_categories}. ")
    if traffic.get("suspicious_count", 0):
        summary += f"{traffic['suspicious_count']:,} records were flagged for further review based on model output. "
    else:
        summary += "No suspicious findings were available in the current analysis result. "
    summary += "These results require analyst validation because the supplied machine-learning CSV has no endpoints or timestamps and contains severe class imbalance."
    story += [_paragraph("Executive summary", styles["Section"]), _paragraph(summary, styles["Body"]),
              _paragraph("Recommended next step: review the listed high-priority findings, their observed/predicted label provenance and supporting traffic features before drawing an operational conclusion.", styles["Body"])]

    story += [_paragraph("Investigation scope and methodology", styles["Section"])]
    scope_rows = [["Scope item", "Value"], ["Dataset", metadata.get("dataset_name", "Unavailable")], ["Source", metadata.get("source", "Unavailable")],
                  ["Full dataset rows", scope.get("full_dataset_rows", 0)], ["Investigated rows", scope.get("investigation_scope_rows", 0)],
                  ["Scope limit", scope.get("scope_limit", "Unavailable")], ["Label filter", scope.get("label_filter", "Unavailable")],
                  ["State revision", scope.get("state_revision", "Unavailable")]]
    story += [_table(scope_rows, [180, 330], colors), Spacer(1, 8), _paragraph("The analysis uses saved numeric preprocessing and tree-based models. The graph is an evidence graph linking flow records, categories, measured features and documented recommendations. It cannot establish endpoint relationships, attacker identity, chronology or causation.", styles["Body"])]

    story += [_paragraph("Traffic analysis findings", styles["Section"])]
    if traffic:
        story += [_paragraph(f"The binary classifier predicted {benign:,} BENIGN and {malicious:,} MALICIOUS records in the selected scope. Observed labels are retained separately from predictions in the supporting exports.", styles["Body"])]
        metrics = traffic.get("metrics", {})
        metric_rows = [["Metric", "Value"]] + [[k, _fmt(v)] for k, v in metrics.items() if isinstance(v, (int, float)) and k in {"accuracy", "precision_macro", "recall_macro", "f1_macro", "f1_weighted"}]
        if len(metric_rows) > 1: story += [_table(metric_rows, [220, 120], colors), Spacer(1, 8)]
        if categories:
            story += [_paragraph("Predicted attack-category distribution", styles["Subsection"]), _table([["Category", "Records"]] + [[str(k), int(v)] for k, v in list(categories.items())[:12]], [220, 120], colors), Spacer(1, 8)]
        if traffic.get("feature_importance_chart") and Path(traffic["feature_importance_chart"]).exists():
            story += [Image(traffic["feature_importance_chart"], width=6.3*inch, height=2.6*inch), Spacer(1, 6), _paragraph("The feature-importance chart shows model-associated evidence, not causal factors.", styles["Small"])]
    else:
        story += [_paragraph("Traffic classification results were not generated for the current investigation scope. No classification claims are made.", styles["Body"])]

    story += [_paragraph("Flow Duration analysis", styles["Section"])]
    if regression:
        story += [_paragraph(f"The regression model produced Flow Duration estimates for {regression.get('rows', 0):,} records. Flow Duration was excluded from its own input schema. Errors are meaningful only in the dataset's original units.", styles["Body"])]
        metric_rows = [["Metric", "Value"]] + [[k.upper(), _fmt(v)] for k, v in regression.get("metrics", {}).items() if isinstance(v, (int, float))]
        story += [_table(metric_rows, [220, 120], colors), Spacer(1, 8)]
        if regression.get("chart") and Path(regression["chart"]).exists():
            story += [Image(regression["chart"], width=6.3*inch, height=2.8*inch), Spacer(1, 6)]
    else:
        story += [_paragraph("Flow Duration regression was not generated for the current investigation scope. No regression conclusion is made.", styles["Body"])]

    story += [_paragraph("Threat intelligence findings", styles["Section"])]
    findings = graph.get("findings", [])
    if findings:
        story += [_paragraph(f"The local evidence graph contains {graph.get('nodes', 0)} nodes and {graph.get('relationships', 0)} relationships for the selected investigation. The following findings are model/data evidence requiring review, not confirmed attack paths.", styles["Body"])]
        for item in findings[:8]:
            story.append(_paragraph(f"Flow {item.get('flow')}: predicted {item.get('prediction', 'Unavailable')}; observed label {item.get('observed_label', 'Unavailable')}. Supporting recommendation: {item.get('recommendation', 'Unavailable')}.", styles["Body"]))
    else:
        story += [_paragraph("No graph findings were available for this current investigation scope.", styles["Body"])]

    story += [_paragraph("Defensive recommendations", styles["Section"])]
    recommendations = graph.get("recommendations", {})
    if recommendations:
        story += [_table([["Observed/predicted category", "Documented guidance"]] + [[str(k), str(v)] for k, v in list(recommendations.items())[:10]], [170, 380], colors), Spacer(1, 8), _paragraph("Recommendations are documented category guidance linked to the evidence graph; they are not automated response commands.", styles["Body"])]
    else:
        story += [_paragraph("No category-specific recommendations were available in the current results.", styles["Body"])]

    story += [_paragraph("Limitations and reliability assessment", styles["Section"]),
              _paragraph("The prepared CICIDS2017 machine-learning CSV contains flow statistics and labels but no source IP, destination IP, source port, protocol, Flow ID or timestamp. The graph therefore cannot establish network topology, host identity, chronology or attacker relationships. The dataset is strongly imbalanced and several attack categories have very low support. Evaluation uses a random holdout from the prepared sample rather than an independent benchmark. Feature importance is associational, not causal; prediction confidence is model probability where supported, not certainty. Review rare-class recall and observed/predicted label differences before relying on any finding.", styles["Body"])]
    story += [_paragraph("Conclusion", styles["Section"]), _paragraph("This investigation establishes model-generated flow classifications, Flow Duration estimates and evidence relationships within the selected scope. It does not establish that a prediction is a confirmed attack or that records represent a connected real-world campaign. Validate high-priority records with additional telemetry or an endpoint-aware dataset before operational action.", styles["Body"])]
    doc = SimpleDocTemplate(str(path), pagesize=letter, rightMargin=42, leftMargin=42, topMargin=42, bottomMargin=42)
    doc.build(story, onFirstPage=_ReportCanvas(), onLaterPages=_ReportCanvas())
    return path


def create_investigation_report_redesigned(context, output_path):
    """Generate the final A4 editorial investigation report."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Spacer, PageBreak, Image, Table, TableStyle
    fonts = _register_report_fonts()
    path = Path(output_path); path.parent.mkdir(parents=True, exist_ok=True)
    width = A4[0] - 40 * mm
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="V2CoverBrand", fontName=fonts["bold"], fontSize=30, leading=34, textColor=colors.HexColor(REPORT_PALETTE["crimson"]), spaceAfter=12))
    styles.add(ParagraphStyle(name="V2CoverTitle", fontName=fonts["bold"], fontSize=22, leading=27, textColor=colors.HexColor(REPORT_PALETTE["navy"]), spaceAfter=7))
    styles.add(ParagraphStyle(name="V2CoverSub", fontName=fonts["regular"], fontSize=11, leading=15, textColor=colors.HexColor(REPORT_PALETTE["muted"]), spaceAfter=6))
    styles.add(ParagraphStyle(name="V2Section", fontName=fonts["bold"], fontSize=18, leading=22, textColor=colors.HexColor(REPORT_PALETTE["navy"]), spaceBefore=10, spaceAfter=8))
    styles.add(ParagraphStyle(name="V2Sub", fontName=fonts["bold"], fontSize=11.5, leading=14, textColor=colors.HexColor(REPORT_PALETTE["teal"]), spaceBefore=7, spaceAfter=5))
    styles.add(ParagraphStyle(name="V2Body", fontName=fonts["regular"], fontSize=9.7, leading=13.3, textColor=colors.HexColor(REPORT_PALETTE["text"]), spaceAfter=7))
    styles.add(ParagraphStyle(name="V2Small", fontName=fonts["regular"], fontSize=8.2, leading=10.2, textColor=colors.HexColor(REPORT_PALETTE["muted"]), spaceAfter=5))
    metadata, scope = context.get("metadata", {}), context.get("scope", {})
    traffic, regression, graph = context.get("traffic") or {}, context.get("regression") or {}, context.get("graph") or {}
    report_charts = _make_report_charts(context, path.parent / "report_charts")
    story = []
    cover = Table([[Paragraph("INTRASEC", styles["V2CoverBrand"])], [Paragraph("Network Threat Investigation and Analytical Assessment", styles["V2CoverTitle"])], [Paragraph("Intelligent Network Threat Analysis and Security Correlation Platform", styles["V2CoverSub"])], [Spacer(1, 18)], [Paragraph("ANALYTICAL INVESTIGATION REPORT  |  SPRINT 1 V2", styles["V2Small"])]], colWidths=[width])
    cover.setStyle(TableStyle([("BACKGROUND", (0,0), (-1,-1), colors.HexColor(REPORT_PALETTE["light"])), ("BOX", (0,0), (-1,-1), .7, colors.HexColor(REPORT_PALETTE["border"])), ("LINEBELOW", (0,0), (-1,0), 3, colors.HexColor(REPORT_PALETTE["crimson"])), ("LEFTPADDING", (0,0), (-1,-1), 18), ("RIGHTPADDING", (0,0), (-1,-1), 18), ("TOPPADDING", (0,0), (-1,-1), 12), ("BOTTOMPADDING", (0,0), (-1,-1), 12)]))
    story += [Spacer(1, 34*mm), cover, Spacer(1, 17*mm)]
    cover_meta = [["Report classification", "Analytical Investigation Report"], ["Dataset", metadata.get("dataset_name", "Unavailable")], ["Investigation reference", metadata.get("reference", "Unavailable")], ["Investigation scope", f"{scope.get('investigation_scope_rows', 0):,} of {scope.get('full_dataset_rows', 0):,} records"], ["Generated", metadata.get("generated_at", "Unavailable")]]
    story += [_table(cover_meta, [46*mm, width-46*mm], colors, fonts["regular"]), Spacer(1, 15*mm), _paragraph("Predictions are analytical outputs and are not confirmations of security incidents.", styles["V2Small"]), PageBreak()]
    benign, malicious = traffic.get("benign", 0), traffic.get("malicious", 0); total = traffic.get("rows", scope.get("investigation_scope_rows", 0)); categories = traffic.get("categories", {})
    top = ", ".join(f"{k} ({v})" for k, v in list(categories.items())[:4]) or "no category results"
    summary = (f"This investigation examined {total:,} records from a full dataset of {scope.get('full_dataset_rows', 0):,}. The current binary model output contains {benign:,} BENIGN and {malicious:,} MALICIOUS predictions, with leading categories {top}. " + (f"{traffic.get('suspicious_count', 0):,} records are marked for further review. " if traffic else "No traffic classification was run for this scope. ") + "The findings support prioritisation, but require validation because the prepared dataset has severe class imbalance and no endpoint or timestamp fields.")
    story += [_paragraph("Executive summary", styles["V2Section"]), _paragraph(summary, styles["V2Body"]), _paragraph("What to investigate next", styles["V2Sub"]), _paragraph("Review high-priority records in Traffic Analysis and Threat Intelligence Explorer. Compare observed labels with model predictions, inspect supporting features and treat recommendations as validation guidance—not automated response.", styles["V2Body"]), _paragraph("Investigation scope and dataset profile", styles["V2Section"])]
    scope_rows = [["Scope item", "Value"], ["Dataset", metadata.get("dataset_name", "Unavailable")], ["Source", metadata.get("source", "Unavailable")], ["Full dataset rows", f"{scope.get('full_dataset_rows', 0):,}"], ["Investigated rows", f"{scope.get('investigation_scope_rows', 0):,}"], ["Scope limit", scope.get("scope_limit", "Unavailable")], ["Label filter", scope.get("label_filter", "Unavailable")], ["State revision", scope.get("state_revision", "Unavailable")]]
    story += [_table(scope_rows, [50*mm, width-50*mm], colors, fonts["regular"]), Spacer(1, 6), _paragraph("Detailed row-level results remain in supporting CSV and JSON exports.", styles["V2Small"]), _paragraph("Methodology and analytical architecture", styles["V2Section"]), _paragraph(f"INTRASEC applies saved numeric preprocessing and tree-based models to the centralized scope. Classification reports binary and attack-category outputs. Flow Duration is excluded from its own regression inputs. NetworkX builds an evidence graph linking NetworkFlow, AttackCategory, TrafficFeature and SecurityRecommendation entities. Neo4j status for this report: {metadata.get('neo4j_status', 'not synchronized; local NetworkX evidence')}.", styles["V2Body"])]
    story += [_paragraph("Network traffic classification findings", styles["V2Section"])]
    if traffic:
        story.append(_paragraph(f"The binary classifier produced {benign:,} BENIGN and {malicious:,} MALICIOUS predictions. Observed labels remain separate in the supporting export.", styles["V2Body"]))
        metric_rows = [["Metric", "Value"]] + [[k.replace("_", " ").title(), _fmt(v)] for k, v in traffic.get("metrics", {}).items() if isinstance(v, (int, float)) and k in {"accuracy", "precision_macro", "recall_macro", "f1_macro", "f1_weighted"}]
        if len(metric_rows) > 1: story += [_table(metric_rows, [66*mm, 30*mm], colors, fonts["regular"]), Spacer(1, 5)]
        if categories: story += [_paragraph("Predicted category distribution", styles["V2Sub"]), _table([["Predicted category", "Records"]] + [[str(k), int(v)] for k, v in list(categories.items())[:10]], [66*mm, 30*mm], colors, fonts["regular"]), Spacer(1, 5)]
        if report_charts.get("feature") and report_charts["feature"].exists(): story += [Image(str(report_charts["feature"]), width=width, height=55*mm), _paragraph("Feature importance is associational model evidence and does not establish causation.", styles["V2Small"])]
    else: story.append(_paragraph("Classification was not run for this scope. No classification conclusion is made.", styles["V2Body"]))
    story += [_paragraph("Flow Duration regression analysis", styles["V2Section"])]
    if regression:
        story.append(_paragraph(f"The saved regression model generated estimates for {regression.get('rows', 0):,} records. Flow Duration was explicitly excluded from the regression input schema, preventing target leakage.", styles["V2Body"]))
        story += [_table([["Metric", "Value"]] + [[str(k).upper(), _fmt(v)] for k, v in regression.get("metrics", {}).items() if isinstance(v, (int, float))], [66*mm, 30*mm], colors, fonts["regular"]), Spacer(1, 5)]
        if report_charts.get("regression") and report_charts["regression"].exists(): story += [Image(str(report_charts["regression"]), width=width, height=55*mm), _paragraph("Observed-versus-predicted comparison is descriptive and is not a confidence interval.", styles["V2Small"])]
    else: story.append(_paragraph("Flow Duration regression was not run for this scope. No regression conclusion is made.", styles["V2Body"]))
    story += [_paragraph("Threat intelligence and evidence graph", styles["V2Section"])]
    findings = graph.get("findings", [])
    story.append(_paragraph(f"The local evidence graph contains {graph.get('nodes', 0)} nodes and {graph.get('relationships', 0)} relationships." if findings else "No graph findings were available for this scope.", styles["V2Body"]))
    if findings:
        story.append(_table([["Flow", "Prediction", "Observed label", "Documented guidance"]] + [[str(x.get("flow", "")), str(x.get("prediction", "")), str(x.get("observed_label", "")), str(x.get("recommendation", ""))] for x in findings[:6]], [27*mm, 29*mm, 29*mm, width-85*mm], colors, fonts["regular"]))
        if report_charts.get("graph") and report_charts["graph"].exists(): story += [Spacer(1, 6), Image(str(report_charts["graph"]), width=width, height=70*mm), _paragraph("The graph visualises evidence associations in the current scope; it is not network topology.", styles["V2Small"])]
    story += [_paragraph("These are evidence associations between flow records, categories, measured features and documented guidance. They are not IP topology, host connections, causal relationships or confirmed attack paths.", styles["V2Body"]), _paragraph("Security recommendations", styles["V2Section"])]
    recs = graph.get("recommendations", {})
    story.append(_table([["Category", "Documented guidance"]] + [[str(k), str(v)] for k, v in list(recs.items())[:8]], [45*mm, width-45*mm], colors, fonts["regular"]) if recs else _paragraph("No category-specific recommendations were available in the current results.", styles["V2Body"]))
    story += [_paragraph("Recommendations are application mappings to documented defensive guidance, not automated response commands.", styles["V2Small"]), _paragraph("Reliability, limitations and interpretation", styles["V2Section"]), _paragraph("The prepared CICIDS2017 machine-learning CSV contains flow statistics and labels but no source IP, destination IP, source port, protocol, Flow ID or timestamp. The graph cannot establish network topology, host identity, chronology or attacker relationships. The dataset is strongly imbalanced, several attack categories have very low support, and evaluation uses a random holdout rather than an independent benchmark. Duplicate records and source-file correlation may make aggregate scores optimistic. Feature importance and individual explanations are associational rather than causal. Classifier confidence is a model probability where supported, not certainty.", styles["V2Body"]), _paragraph("Conclusion", styles["V2Section"]), _paragraph("This investigation establishes model-generated flow classifications, Flow Duration estimates and evidence relationships within the selected scope. It does not establish that a prediction is a confirmed incident or that records form a connected campaign. Validate high-priority findings with additional telemetry or an endpoint-aware dataset before operational action.", styles["V2Body"])]
    doc = SimpleDocTemplate(str(path), pagesize=A4, rightMargin=20*mm, leftMargin=20*mm, topMargin=18*mm, bottomMargin=18*mm, title="INTRASEC Network Threat Investigation", author="INTRASEC")
    doc.build(story, onFirstPage=_ReportCanvas(fonts), onLaterPages=_ReportCanvas(fonts))
    return path


# Preserve the original public function name while routing it to the V2 layout.
create_investigation_report = create_investigation_report_redesigned


def export_investigation_bundle(context, output_dir):
    """Write machine-readable supporting exports for the current investigation."""
    out = Path(output_dir); out.mkdir(parents=True, exist_ok=True)
    files = []
    traffic = context.get("traffic") or {}; regression = context.get("regression") or {}; graph = context.get("graph") or {}
    if isinstance(traffic.get("frame"), pd.DataFrame):
        path = out / "classification_predictions.csv"; traffic["frame"].to_csv(path, index=False); files.append(path)
    if isinstance(regression.get("frame"), pd.DataFrame):
        path = out / "regression_predictions.csv"; regression["frame"].to_csv(path, index=False); files.append(path)
    findings = pd.DataFrame(graph.get("findings", []))
    if not findings.empty:
        path = out / "investigation_findings.csv"; findings.to_csv(path, index=False); files.append(path)
    scope_path = out / "investigation_scope.json"; scope_path.write_text(json.dumps({"scope": context.get("scope", {}), "metadata": context.get("metadata", {})}, indent=2, default=_json_default), encoding="utf-8"); files.append(scope_path)
    result_json = out / "investigation_results.json"
    serializable = {"metadata": context.get("metadata", {}), "scope": context.get("scope", {}),
                    "traffic": {k: v for k, v in traffic.items() if k != "frame"},
                    "regression": {k: v for k, v in regression.items() if k != "frame"},
                    "graph": {k: v for k, v in graph.items() if k not in {"local", "frame"}}}
    result_json.write_text(json.dumps(serializable, indent=2, default=_json_default), encoding="utf-8"); files.append(result_json)
    local = graph.get("local")
    if local is not None:
        node_path = out / "graph_nodes.csv"; pd.DataFrame([{"id": n, **d} for n, d in local.graph.nodes(data=True)]).to_csv(node_path, index=False); files.append(node_path)
        edge_path = out / "graph_relationships.csv"; pd.DataFrame([{"source": u, "target": v, **d} for u, v, d in local.graph.edges(data=True)]).to_csv(edge_path, index=False); files.append(edge_path)
        graphml = out / "investigation_evidence_graph.graphml"
        import networkx as nx
        nx.write_graphml(local.graph, graphml); files.append(graphml)
    return files


def export_evaluation_charts(class_bundle, reg_bundle, output_dir):
    out = Path(output_dir); out.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"figure.facecolor":PALETTE["bg"], "axes.facecolor":PALETTE["panel"],
                         "axes.labelcolor":PALETTE["text"], "text.color":PALETTE["text"],
                         "xtick.color":PALETTE["muted"], "ytick.color":PALETTE["muted"]})
    if class_bundle:
        metrics = class_bundle.get("all_metrics", {class_bundle["name"]:class_bundle.get("metrics",{})})
        names = list(metrics); vals = [metrics[n].get("f1_macro", metrics[n]["f1_weighted"]) for n in names]
        fig, ax = plt.subplots(figsize=(7,4)); ax.bar(names, vals, color=PALETTE["red"])
        ax.set_ylim(0,1); ax.set_ylabel("Macro F1"); ax.set_title("Network classifier comparison")
        fig.tight_layout(); fig.savefig(out/"classifier_comparison.png", dpi=150); plt.close(fig)
    if reg_bundle and reg_bundle.get("evaluation"):
        actual = reg_bundle["evaluation"]["actual"]; predicted = reg_bundle["evaluation"]["predicted"]
        fig, ax = plt.subplots(figsize=(6,6)); ax.scatter(actual, predicted, s=8, alpha=.35, color=PALETTE["blue"])
        ax.set_xlabel("Actual Flow Duration"); ax.set_ylabel("Predicted Flow Duration"); ax.set_title("Actual vs predicted")
        fig.tight_layout(); fig.savefig(out/"duration_actual_vs_predicted.png", dpi=150); plt.close(fig)
        residual = [a-p for a,p in zip(actual,predicted)]
        fig, ax = plt.subplots(figsize=(7,4)); ax.hist(residual, bins=40, color=PALETTE["red"])
        ax.set_xlabel("Residual"); ax.set_ylabel("Count"); ax.set_title("Flow Duration residuals")
        fig.tight_layout(); fig.savefig(out/"duration_residuals.png", dpi=150); plt.close(fig)
    return sorted(out.glob("*.png"))


def create_pdf_report(class_bundle, reg_bundle, output_path, dataset_summary=None):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image, PageBreak
    path = Path(output_path); path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(path), pagesize=letter)
    styles = getSampleStyleSheet(); story = [Paragraph("INTRASEC | Sprint 1 Evaluation", styles["Title"]),
        Paragraph(datetime.now(timezone.utc).strftime("Generated %Y-%m-%d %H:%M UTC"), styles["Normal"]), Spacer(1,14)]
    if dataset_summary:
        story.append(Paragraph("Dataset overview", styles["Heading2"]))
        rows = [[str(k), str(v)] for k,v in dataset_summary.items()]
        table = Table([["Metric","Value"]]+rows, colWidths=[220,260]); table.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#1C2738")),("TEXTCOLOR",(0,0),(-1,0),colors.white),
            ("GRID",(0,0),(-1,-1),.4,colors.HexColor("#CBD5E1")),("PADDING",(0,0),(-1,-1),6)])); story += [table,Spacer(1,12)]
    if class_bundle:
        story.append(Paragraph("Network classification", styles["Heading2"]))
        metrics = class_bundle.get("metrics",{})
        story.append(Paragraph(f"Selected model: {class_bundle.get('name','unknown')} | " + " | ".join(
            f"{k}: {v:.4f}" for k,v in metrics.items() if isinstance(v,(int,float))), styles["BodyText"]))
    if reg_bundle:
        story.append(Paragraph("Flow Duration regression", styles["Heading2"]))
        story.append(Paragraph(f"Selected model: {reg_bundle.get('name','unknown')} | " + " | ".join(
            f"{k}: {v:.4f}" for k,v in reg_bundle.get("metrics",{}).items()), styles["BodyText"]))
    story += [Spacer(1,10), Paragraph(
        "Evaluation note: metrics are from a random holdout within this compact sample, not an independent dataset. CICIDS2017 labels are highly imbalanced; weighted scores are driven mainly by common classes. Review macro scores and per-class support/recall, especially for rare attacks, before using these models operationally.",
        styles["Italic"])]
    chart = path.parent.parent / "visualizations" / "classifier_comparison.png"
    if chart.exists():
        story += [PageBreak(), Paragraph("Model comparison", styles["Heading1"]), Spacer(1,14),
                  Image(str(chart), width=500, height=286)]
    doc.build(story)
    return path
