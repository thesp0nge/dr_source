import os
import logging
import time
import importlib.metadata
from typing import List, Dict
from tqdm import tqdm

from dr_source.api import AnalyzerPlugin, Vulnerability
from dr_source.core.db import ScanDatabase
from dr_source.core.project_index import ProjectIndex
from dr_source.core.context import AnalysisContext
from dr_source.core.diagnostics import ScanDiagnostics, ResolutionDiagnosticConflict
from dr_source.core.result import ScanMetrics, ScanResult
from dr_source.core.utils import timeout_session, TimeoutException

logger = logging.getLogger(__name__)


class Scanner:
    """
    The main orchestrator. Scans a codebase by loading and
    running all registered analyzer plugins.
    """

    def __init__(self, target_path: str, timeout: int = 0):
        self.target_path = target_path
        self.timeout = timeout
        self.db = ScanDatabase(project_name=target_path)
        analysis_root = self.target_path if os.path.isdir(self.target_path) else os.path.dirname(self.target_path)
        self.project_root = os.path.normpath(os.path.abspath(analysis_root or os.curdir))
        self.project_index = ProjectIndex(project_root=self.project_root)
        self.diagnostics = ScanDiagnostics()
        self.analysis_context = AnalysisContext(self.project_index, self.project_root, self.diagnostics)
        self._prepared_plugins: List[AnalyzerPlugin] = []

        # This will hold { ".java": [JavaPlugin], ".*": [RegexPlugin], ... }
        self.extension_map: Dict[str, List[AnalyzerPlugin]] = {}

        self.scan_id: int = -1
        self.num_files_analyzed: int = 0
        self.scan_duration: float = 0.0
        self.all_findings: List[Vulnerability] = []
        self.last_interrupt_time: float = 0.0

        self.load_plugins()
        logger.debug(f"Extension Map: {self.extension_map.keys()}")
        
        # Define common directories and file extensions to ignore
        self.ignored_dirs = [
            ".git", ".svn", ".hg", "__pycache__", "node_modules", "vendor",
            "dist", "build", "target", "out", "bin", "tmp", "temp", "log",
            "test-output", "report", "results" # Added 'results' based on previous observation
        ]
        self.ignored_extensions = [
            ".log", ".tmp", ".temp", ".bak", ".swp", ".class", ".jar", ".war",
            ".ear", ".dll", ".exe", ".o", ".so", ".obj", ".pyc", ".pyo",
            ".iml", ".ipr", ".iws", ".md", ".txt", ".json", ".xml", ".yaml", ".yml"
        ]

    def load_plugins(self):
        """
        Discovers and loads all plugins registered under
        the 'dr_source.plugins' entry point.
        """
        logger.debug("Loading analyzer plugins...")

        try:
            try:
                entry_points = importlib.metadata.entry_points(group="dr_source.plugins")
            except TypeError:
                # Python 3.9's stdlib importlib.metadata does not support the
                # group keyword. Keep compatibility with every supported
                # Python version while avoiding the deprecated dict API when
                # the selectable API is available.
                discovered = importlib.metadata.entry_points()
                if hasattr(discovered, "select"):
                    entry_points = discovered.select(group="dr_source.plugins")
                else:
                    entry_points = discovered.get("dr_source.plugins", [])
        except Exception as e:
            logger.error(f"Error loading entry points: {e}")
            entry_points = []

        for ep in entry_points:
            try:
                plugin_class = ep.load()
                plugin_instance: AnalyzerPlugin = plugin_class()

                logger.debug(f"  - Loaded plugin: {plugin_instance.name}")

                for ext in plugin_instance.get_supported_extensions():
                    if ext not in self.extension_map:
                        self.extension_map[ext] = []
                    self.extension_map[ext].append(plugin_instance)

            except Exception as e:
                logger.error(f"Failed to load plugin {ep.name}: {e}")

    def _plugins_for_file(self, file_path: str) -> List[AnalyzerPlugin]:
        """Return only the plugins that should process ``file_path``.

        Explicit plugins may opt into otherwise ignored extensions (for example,
        the dependency analyzer handles requirements.txt and pom.xml). Catch-all
        plugins never receive ignored text, metadata, or binary files.
        """
        _, ext = os.path.splitext(file_path)
        plugins = [
            plugin
            for plugin in self.extension_map.get(ext, [])
            if plugin.supports_file(file_path)
        ]

        if ext not in self.ignored_extensions:
            plugins.extend(
                plugin
                for plugin in self.extension_map.get(".*", [])
                if plugin.supports_file(file_path)
            )

        # A plugin may be registered under more than one matching key. Deduplicate
        # by identity because third-party plugin objects are not required to hash.
        unique_plugins = []
        seen_plugin_ids = set()
        for plugin in plugins:
            if id(plugin) not in seen_plugin_ids:
                unique_plugins.append(plugin)
                seen_plugin_ids.add(id(plugin))
        return unique_plugins

    def scan(self) -> ScanResult:
        """
        Walks the target directory, delegates files to plugins,
        saves results to the database, and returns a detached ScanResult.
        Legacy result attributes and persistence behavior remain populated.
        """
        logger.debug(f"Starting scan on: {self.target_path}")
        indexing = self.analysis_context._indexing
        indexing.begin()

        self.scan_id = self.db.start_scan()
        start_time = time.time()

        all_findings_dataclass: List[Vulnerability] = []

        # 1. Collection Phase: Find all files that have at least one plugin
        logger.debug("Collecting files to scan...")
        files_to_scan = []

        if os.path.isfile(self.target_path):
            if self._plugins_for_file(self.target_path):
                files_to_scan.append(self.target_path)
        elif os.path.isdir(self.target_path):
            for root, dirs, files in os.walk(self.target_path):
                # Pruning dirs in place prevents os.walk from descending into them.
                dirs[:] = [directory for directory in dirs if directory not in self.ignored_dirs]
                for file in files:
                    file_path = os.path.join(root, file)
                    if self._plugins_for_file(file_path):
                        files_to_scan.append(file_path)
        else:
            logger.warning(f"Target path '{self.target_path}' is neither a file nor a directory. Skipping scan.")

        logger.debug(f"Files to scan: {files_to_scan}")

        # Prepare each instance once, including plugins registered for multiple
        # extensions. Retain references to avoid object-ID reuse across scans.
        for plugins in self.extension_map.values():
            for plugin in plugins:
                if not any(plugin is prepared for prepared in self._prepared_plugins):
                    plugin.prepare(self.analysis_context)
                    self._prepared_plugins.append(plugin)

        # 1.5 Indexing Phase: Collect global symbols across all files
        for file_path in tqdm(files_to_scan, desc="Indexing project", unit="file"):
            plugins = self._plugins_for_file(file_path)
            indexing.expect(file_path, plugins)
            succeeded = []
            
            try:
                with timeout_session(self.timeout):
                    for plugin in plugins:
                        try:
                            plugin.index(file_path, self.project_index)
                        except TimeoutException:
                            raise
                        except Exception as e:
                            logger.error(f"Indexing failed for {plugin.name} on {file_path}: {e}")
                        else:
                            succeeded.append(plugin)
            except TimeoutException:
                logger.error(f"Indexing timed out for {file_path} after {self.timeout} seconds. Skipping file.")
                continue
            except KeyboardInterrupt:
                current_time = time.time()
                if current_time - self.last_interrupt_time < 2:
                    logger.warning("\nDouble Ctrl+C detected. Aborting scan...")
                    raise
                self.last_interrupt_time = current_time
                logger.warning(f"\nIndexing interrupted by user for {file_path}. Skipping to next file... (Press Ctrl+C again to abort)")
                continue
            # A timeout or interrupt before the file's indexing session exits
            # leaves its work incomplete even if a plugin registered evidence.
            indexing.succeed(file_path, succeeded)

        indexing.seal()
        # 2. Analysis Phase: Iterate with Progress Bar
        reported_keys = set() # For deduplication
        for file_path in tqdm(files_to_scan, desc="Analyzing files", unit="file"):
            plugins_to_run = self._plugins_for_file(file_path)

            try:
                with timeout_session(self.timeout):
                    for plugin in plugins_to_run:
                        try:
                            with indexing.analyzing(plugin, file_path):
                                findings = plugin.analyze(file_path)
                            # Deduplicate findings
                            for f in findings:
                                key = (f.file_path, f.line_number, f.vulnerability_type, f.message)
                                if key not in reported_keys:
                                    all_findings_dataclass.append(f)
                                    reported_keys.add(key)
                        except TimeoutException:
                            raise
                        except ResolutionDiagnosticConflict:
                            raise
                        except Exception as e:
                            # Log to file/stderr so it doesn't break the progress bar
                            logger.error(f"Plugin {plugin.name} failed on {file_path}: {e}")
            except TimeoutException:
                logger.error(f"Analysis timed out for {file_path} after {self.timeout} seconds. Skipping file.")
                continue
            except KeyboardInterrupt:
                current_time = time.time()
                if current_time - self.last_interrupt_time < 2:
                    logger.warning("\nDouble Ctrl+C detected. Aborting scan...")
                    raise
                self.last_interrupt_time = current_time
                logger.warning(f"\nAnalysis interrupted by user for {file_path}. Skipping to next file... (Press Ctrl+C again to abort)")
                continue

        # 3. Save Results
        all_findings_dict = []
        for vuln in all_findings_dataclass:
            all_findings_dict.append(
                {
                    "file": vuln.file_path,
                    "vuln_type": vuln.vulnerability_type,
                    "match": vuln.message,
                    "line": vuln.line_number,
                    "severity": vuln.severity,
                    "plugin_name": vuln.plugin_name,
                    "trace": " -> ".join(vuln.trace),
                }
            )

        if all_findings_dict:
            try:
                self.db.store_vulnerabilities(self.scan_id, all_findings_dict)
            except Exception as e:
                logger.error(f"Failed to store vulnerabilities in database: {e}")

        scan_duration = time.time() - start_time

        self.num_files_analyzed = len(files_to_scan)
        self.scan_duration = scan_duration
        self.all_findings = all_findings_dataclass

        self.db.update_scan_summary(
            self.scan_id,
            num_vulnerabilities=len(all_findings_dict),
            num_files_analyzed=self.num_files_analyzed,
            scan_duration=self.scan_duration,
        )
        return ScanResult(
            findings=tuple(self.all_findings),
            diagnostics=self.diagnostics.resolution_events(),
            metrics=ScanMetrics(
                files_selected=self.num_files_analyzed,
                duration_seconds=self.scan_duration,
            ),
        )
