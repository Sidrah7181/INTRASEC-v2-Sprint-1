"""Shared investigation context for the INTRASEC application.

The UI has one dataset entry point.  This object keeps the validated full
dataset separate from the analyst-selected investigation scope so that tabs
never reload or silently choose different records.
"""
from dataclasses import dataclass, field
from typing import Any
import pandas as pd


@dataclass
class InvestigationState:
    full_frame: pd.DataFrame | None = None
    scope_frame: pd.DataFrame | None = None
    source_files: list[str] = field(default_factory=list)
    scope_limit: int | None = None
    label_filter: str = "All labels"
    revision: int = 0
    status: str = "Dataset not loaded"
    results: dict[str, Any] = field(default_factory=dict)

    def clear(self, status="Dataset not loaded"):
        self.full_frame = None
        self.scope_frame = None
        self.source_files = []
        self.scope_limit = None
        self.label_filter = "All labels"
        self.results.clear()
        self.revision += 1
        self.status = status

    def set_dataset(self, frame, source_files=None, scope_limit=None, label_filter="All labels"):
        self.full_frame = frame.reset_index(drop=True).copy()
        self.source_files = [str(path) for path in (source_files or [])]
        self.set_scope(scope_limit=scope_limit, label_filter=label_filter, invalidate=False)
        self.revision += 1
        self.status = "Dataset loaded; investigation scope is ready"

    def set_scope(self, scope_limit=None, label_filter="All labels", invalidate=True):
        if self.full_frame is None:
            raise ValueError("Load a dataset before selecting an investigation scope.")
        frame = self.full_frame
        label_filter = str(label_filter or "All labels")
        if label_filter != "All labels" and "Label" in frame.columns:
            frame = frame[frame["Label"].astype(str) == label_filter]
        if scope_limit not in (None, ""):
            limit = max(1, int(float(scope_limit)))
            frame = frame.head(limit)
            self.scope_limit = limit
        else:
            self.scope_limit = None
        self.label_filter = label_filter
        self.scope_frame = frame.reset_index(drop=True).copy()
        if invalidate:
            self.results.clear()
            self.revision += 1
            self.status = "Investigation scope changed; previous results must be regenerated"

    @property
    def loaded(self):
        return self.full_frame is not None

    @property
    def scope_rows(self):
        return 0 if self.scope_frame is None else len(self.scope_frame)

    def scope_metadata(self):
        return {
            "state_revision": self.revision,
            "full_dataset_rows": 0 if self.full_frame is None else len(self.full_frame),
            "investigation_scope_rows": self.scope_rows,
            "scope_limit": self.scope_limit or "all filtered rows",
            "label_filter": self.label_filter,
            "source_files": self.source_files,
            "status": self.status,
        }


STATE = InvestigationState()
