"""Explicit services shared throughout one scanner lifecycle."""

import os
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Optional

from dr_source.core.diagnostics import ScanDiagnostics
from dr_source.core.project_index import ProjectIndex


class _IndexingEvidence:
    """Internal scan evidence for analyzers that require complete indexing."""

    def __init__(self):
        self._passes = 0
        self._expected: dict[int, set[str]] = defaultdict(set)
        self._registered: dict[int, set[str]] = defaultdict(set)
        self._succeeded: dict[int, set[str]] = defaultdict(set)
        self._complete: set[int] = set()
        self._active: Optional[int] = None

    def begin(self):
        self._passes += 1
        self._expected.clear()
        self._registered.clear()
        self._succeeded.clear()
        self._complete.clear()
        self._active = None

    def expect(self, file_path, plugins):
        path = os.path.abspath(file_path)
        for plugin in plugins:
            self._expected[id(plugin)].add(path)

    def register(self, plugin, file_path):
        self._registered[id(plugin)].add(os.path.abspath(file_path))

    def succeed(self, file_path, plugins):
        path = os.path.abspath(file_path)
        for plugin in plugins:
            self._succeeded[id(plugin)].add(path)

    def seal(self):
        # A repeated scan can still use the legacy index, which retains symbols
        # and binding state. Its contents cannot certify a new snapshot.
        if self._passes == 1:
            self._complete = {
                key for key, paths in self._expected.items()
                if paths == self._registered[key] == self._succeeded[key]
            }

    @contextmanager
    def analyzing(self, plugin, file_path):
        key = id(plugin)
        if key in self._complete and os.path.abspath(file_path) in self._expected[key]:
            self._active = key
        try:
            yield
        finally:
            self._active = None

    def complete_for(self, plugin):
        return self._active == id(plugin)


@dataclass(frozen=True)
class AnalysisContext:
    project_index: ProjectIndex
    project_root: str
    diagnostics: ScanDiagnostics
    _indexing: _IndexingEvidence = field(default_factory=_IndexingEvidence, init=False, repr=False, compare=False)
