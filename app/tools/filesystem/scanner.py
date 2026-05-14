"""
AI Agent File Scanner

High-performance intelligent filesystem scanner
for autonomous AI agent platforms.

Features:
- Safe directory scanning
- Metadata indexing
- Relevance scoring
- Binary detection
- Hash generation
- Streaming content search
- Context-aware scanning
- Visual tree rendering
- Token-aware architecture
"""

from pathlib import Path
from typing import (
    List,
    Optional,
    Set,
    Dict,
    Generator,
    Tuple,
    Callable,
    Iterator,
)

from dataclasses import dataclass, field
from collections import defaultdict
from enum import Enum

import hashlib
import fnmatch
import mimetypes
import os


# =========================================================
# ENUMS
# =========================================================

class NodeType(Enum):
    FILE = "file"
    DIRECTORY = "directory"


class FileCategory(Enum):
    SOURCE_CODE = "source_code"
    CONFIG = "config"
    DOCUMENTATION = "documentation"
    ASSET = "asset"
    BINARY = "binary"
    UNKNOWN = "unknown"


class ScanMode(Enum):
    FAST = "fast"
    FULL = "full"
    AI_CONTEXT = "ai_context"


# =========================================================
# METADATA MODELS
# =========================================================

@dataclass
class FileMetadata:
    path: Path
    extension: str
    size: int
    modified_time: float
    category: FileCategory
    is_binary: bool
    sha256: str
    relevance_score: int


@dataclass
class ScanSummary:
    total_files: int = 0
    total_directories: int = 0
    total_size: int = 0
    extension_counts: Dict[str, int] = field(
        default_factory=dict
    )


@dataclass
class ScanResult:
    files: List[FileMetadata] = field(default_factory=list)
    directories: List[Path] = field(default_factory=list)

    by_extension: Dict[
        str,
        List[FileMetadata]
    ] = field(default_factory=lambda: defaultdict(list))

    summary: ScanSummary = field(
        default_factory=ScanSummary
    )


# =========================================================
# FILE SCANNER
# =========================================================

class FileScanner:

    DEFAULT_IGNORE_DIRS = {
        ".git",
        ".svn",
        ".hg",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".tox",
        ".idea",
        ".vscode",
        "node_modules",
        "venv",
        ".venv",
        "env",
        "build",
        "dist",
        "target",
        ".cache",
        "coverage",
        "htmlcov",
    }

    DEFAULT_IGNORE_FILES = {
        ".DS_Store",
        "Thumbs.db",
        "*.pyc",
        "*.pyo",
        "*.class",
        "*.o",
        "*.so",
        "*.dll",
        "*.exe",
        "*.bin",
    }

    SOURCE_CODE_EXTENSIONS = {
        ".py",
        ".js",
        ".ts",
        ".dart",
        ".java",
        ".cpp",
        ".c",
        ".go",
        ".rs",
        ".php",
        ".swift",
        ".kt",
    }

    CONFIG_EXTENSIONS = {
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".env",
    }

    DOC_EXTENSIONS = {
        ".md",
        ".txt",
        ".rst",
    }

    ASSET_EXTENSIONS = {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".mp4",
        ".mp3",
    }

    IMPORTANT_FILES = {
        "main.py": 100,
        "app.py": 95,
        "routes.py": 90,
        "settings.py": 90,
        "requirements.txt": 90,
        "package.json": 90,
        "pubspec.yaml": 95,
        "dockerfile": 85,
        "README.md": 80,
    }

    ALLOWED_ROOTS = [
        Path.cwd()
    ]

    def __init__(
        self,
        ignore_dirs: Optional[Set[str]] = None,
        ignore_files: Optional[Set[str]] = None,
    ):

        self.ignore_dirs = (
            ignore_dirs
            or self.DEFAULT_IGNORE_DIRS.copy()
        )

        self.ignore_files = (
            ignore_files
            or self.DEFAULT_IGNORE_FILES.copy()
        )

    # =====================================================
    # MAIN SCANNER
    # =====================================================

    def scan_directory(
        self,
        path: str,
        recursive: bool = True,
        include_hidden: bool = False,
        max_files: int = 1000,
        max_depth: int = 8,
        scan_mode: ScanMode = ScanMode.AI_CONTEXT,
    ) -> ScanResult:

        root = Path(path).resolve()

        self._validate_root(root)

        result = ScanResult()

        scanned_files = 0

        iterator = (
            root.rglob("*")
            if recursive
            else root.glob("*")
        )

        for item in iterator:

            try:

                if item.is_symlink():
                    continue

                if self._should_ignore(
                    item,
                    include_hidden
                ):
                    continue

                depth = len(item.relative_to(root).parts)

                if depth > max_depth:
                    continue

                if item.is_dir():

                    result.directories.append(item)

                    result.summary.total_directories += 1

                    continue

                if item.is_file():

                    metadata = self._build_metadata(item)

                    if (
                        scan_mode == ScanMode.AI_CONTEXT
                        and metadata.category
                        == FileCategory.BINARY
                    ):
                        continue

                    result.files.append(metadata)

                    result.by_extension[
                        metadata.extension
                    ].append(metadata)

                    result.summary.total_files += 1

                    result.summary.total_size += (
                        metadata.size
                    )

                    result.summary.extension_counts[
                        metadata.extension
                    ] = (
                        result.summary.extension_counts.get(
                            metadata.extension,
                            0
                        ) + 1
                    )

                    scanned_files += 1

                    if scanned_files >= max_files:
                        break

            except (
                PermissionError,
                OSError,
                ValueError,
            ):
                continue

        result.files.sort(
            key=lambda f: f.relevance_score,
            reverse=True
        )

        return result

    # =====================================================
    # FIND FILES
    # =====================================================

    def find_files(
        self,
        path: str,
        extensions: Optional[List[str]] = None,
        exclude_patterns: Optional[List[str]] = None,
    ) -> List[Path]:

        root = Path(path)

        results = []

        exclude_patterns = exclude_patterns or []

        for current_root, dirs, files in os.walk(
            root,
            followlinks=False
        ):

            dirs[:] = [
                d for d in dirs
                if not self._should_ignore(
                    Path(current_root) / d,
                    False
                )
            ]

            for filename in files:

                file_path = (
                    Path(current_root) / filename
                )

                if self._should_ignore(
                    file_path,
                    False
                ):
                    continue

                if extensions:
                    if (
                        file_path.suffix.lower()
                        not in extensions
                    ):
                        continue

                if any(
                    fnmatch.fnmatch(
                        filename,
                        pattern
                    )
                    for pattern in exclude_patterns
                ):
                    continue

                results.append(file_path)

        return results

    # =====================================================
    # STREAMING CONTENT SEARCH
    # =====================================================

    def search_content(
        self,
        path: str,
        query: str,
        case_sensitive: bool = False,
    ) -> Generator[
        Tuple[Path, int, str],
        None,
        None
    ]:

        files = self.find_files(path)

        for file_path in files:

            try:

                if self.is_binary_file(file_path):
                    continue

                with open(
                    file_path,
                    "r",
                    encoding="utf-8",
                    errors="ignore"
                ) as f:

                    for line_number, line in enumerate(
                        f,
                        1
                    ):

                        search_line = (
                            line
                            if case_sensitive
                            else line.lower()
                        )

                        search_query = (
                            query
                            if case_sensitive
                            else query.lower()
                        )

                        if search_query in search_line:

                            yield (
                                file_path,
                                line_number,
                                line.strip()
                            )

            except (
                UnicodeDecodeError,
                PermissionError,
                OSError,
            ):
                continue

    # =====================================================
    # VISUAL TREE
    # =====================================================

    def get_visual_tree(
        self,
        path: str,
        max_depth: int = 2,
    ) -> str:

        root = Path(path)

        lines = []

        def walk(
            current: Path,
            prefix: str = "",
            depth: int = 0,
        ):

            if depth > max_depth:
                return

            try:

                items = sorted(current.iterdir())

                for item in items:

                    if self._should_ignore(
                        item,
                        False
                    ):
                        continue

                    icon = (
                        "📁"
                        if item.is_dir()
                        else "📄"
                    )

                    lines.append(
                        f"{prefix}{icon} {item.name}"
                    )

                    if item.is_dir():

                        walk(
                            item,
                            prefix + "  ",
                            depth + 1,
                        )

            except PermissionError:
                return

        lines.append(f"📁 {root.name}")

        walk(root)

        return "\n".join(lines)

    # =====================================================
    # METADATA
    # =====================================================

    def _build_metadata(
        self,
        file_path: Path,
    ) -> FileMetadata:

        stat = file_path.stat()

        extension = (
            file_path.suffix.lower()
            or "no_extension"
        )

        is_binary = self.is_binary_file(
            file_path
        )

        category = self._categorize_file(
            extension,
            is_binary
        )

        sha256 = self._calculate_sha256(
            file_path
        )

        relevance_score = (
            self._calculate_relevance(
                file_path,
                category
            )
        )

        return FileMetadata(
            path=file_path,
            extension=extension,
            size=stat.st_size,
            modified_time=stat.st_mtime,
            category=category,
            is_binary=is_binary,
            sha256=sha256,
            relevance_score=relevance_score,
        )

    # =====================================================
    # RELEVANCE SCORING
    # =====================================================

    def _calculate_relevance(
        self,
        file_path: Path,
        category: FileCategory,
    ) -> int:

        filename = file_path.name.lower()

        if filename in self.IMPORTANT_FILES:
            return self.IMPORTANT_FILES[filename]

        if category == FileCategory.SOURCE_CODE:
            return 80

        if category == FileCategory.CONFIG:
            return 70

        if category == FileCategory.DOCUMENTATION:
            return 40

        if category == FileCategory.ASSET:
            return 10

        return 1

    # =====================================================
    # FILE CATEGORY
    # =====================================================

    def _categorize_file(
        self,
        extension: str,
        is_binary: bool,
    ) -> FileCategory:

        if is_binary:
            return FileCategory.BINARY

        if extension in self.SOURCE_CODE_EXTENSIONS:
            return FileCategory.SOURCE_CODE

        if extension in self.CONFIG_EXTENSIONS:
            return FileCategory.CONFIG

        if extension in self.DOC_EXTENSIONS:
            return FileCategory.DOCUMENTATION

        if extension in self.ASSET_EXTENSIONS:
            return FileCategory.ASSET

        return FileCategory.UNKNOWN

    # =====================================================
    # HASHING
    # =====================================================

    def _calculate_sha256(
        self,
        file_path: Path,
    ) -> str:

        sha256 = hashlib.sha256()

        try:

            with open(file_path, "rb") as f:

                for chunk in iter(
                    lambda: f.read(4096),
                    b""
                ):
                    sha256.update(chunk)

            return sha256.hexdigest()

        except Exception:
            return ""

    # =====================================================
    # BINARY DETECTION
    # =====================================================

    def is_binary_file(
        self,
        path: Path,
    ) -> bool:

        try:

            with open(path, "rb") as f:
                chunk = f.read(1024)

            return b"\x00" in chunk

        except Exception:
            return True

    # =====================================================
    # IGNORE RULES
    # =====================================================

    def _should_ignore(
        self,
        path: Path,
        include_hidden: bool,
    ) -> bool:

        name = path.name

        if (
            not include_hidden
            and name.startswith(".")
        ):
            return True

        if path.is_dir():
            return name in self.ignore_dirs

        for pattern in self.ignore_files:

            if fnmatch.fnmatch(
                name,
                pattern
            ):
                return True

        return False

    # =====================================================
    # ROOT VALIDATION
    # =====================================================

    def _validate_root(
        self,
        path: Path,
    ):

        resolved = path.resolve()

        if not any(
            str(resolved).startswith(
                str(root.resolve())
            )
            for root in self.ALLOWED_ROOTS
        ):
            raise PermissionError(
                f"Scanning not allowed: {resolved}"
            )

    # =====================================================
    # CUSTOM IGNORE RULES
    # =====================================================

    def add_ignore_pattern(
        self,
        pattern: str,
        is_dir: bool = False,
    ):

        if is_dir:
            self.ignore_dirs.add(pattern)
        else:
            self.ignore_files.add(pattern)