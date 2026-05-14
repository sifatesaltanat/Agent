"""
AI Agent Path Manager

Enterprise-grade path management system
for autonomous AI agent platforms.

Features:
- Secure sandbox validation
- Safe symlink handling
- Operation-specific policies
- Path traversal protection
- Reserved path protection
- Sensitive path classification
- Audit logging
- Cross-platform normalization
- Filename sanitization
- AI-oriented path categorization
"""

from pathlib import Path
from typing import (
    Optional,
    List,
    Tuple,
    Dict,
)

from dataclasses import dataclass
from enum import Enum
from urllib.parse import urlparse

import os
import re
import logging


# =========================================================
# LOGGING
# =========================================================

logger = logging.getLogger(__name__)


# =========================================================
# ENUMS
# =========================================================

class PathOperation(Enum):
    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    SCAN = "scan"
    CREATE = "create"


class PathCategory(Enum):
    SOURCE = "source"
    CONFIG = "config"
    DOCUMENTATION = "documentation"
    ASSET = "asset"
    SYSTEM = "system"
    SENSITIVE = "sensitive"
    DEPENDENCY = "dependency"
    GENERATED = "generated"
    CACHE = "cache"
    TEMP = "temp"
    UNKNOWN = "unknown"


# =========================================================
# DATA MODELS
# =========================================================

@dataclass
class PathInfo:

    absolute_path: str
    relative_path: str

    exists: bool

    is_file: bool
    is_directory: bool
    is_symlink: bool

    is_readable: bool
    is_writable: bool

    parent: str

    name: str
    stem: str

    extension: Optional[str]

    category: PathCategory


# =========================================================
# PATH MANAGER
# =========================================================

class PathManager:

    MAX_PATH_LENGTH = 4096

    # =============================================
    # SENSITIVE DIRECTORIES
    # =============================================

    SENSITIVE_DIRS = {
        ".git",
        ".ssh",
        ".aws",
        ".config",
        ".npm",
        ".gnupg",
    }

    # =============================================
    # DEPENDENCY DIRECTORIES
    # =============================================

    DEPENDENCY_DIRS = {
        "node_modules",
        "venv",
        ".venv",
        "env",
    }

    # =============================================
    # GENERATED DIRECTORIES
    # =============================================

    GENERATED_DIRS = {
        "dist",
        "build",
        "target",
    }

    # =============================================
    # CACHE DIRECTORIES
    # =============================================

    CACHE_DIRS = {
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".cache",
    }

    # =============================================
    # SOURCE EXTENSIONS
    # =============================================

    SOURCE_EXTENSIONS = {
        ".py",
        ".js",
        ".ts",
        ".dart",
        ".java",
        ".cpp",
        ".go",
        ".rs",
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

    # =============================================
    # BLOCKED EXECUTABLE EXTENSIONS
    # =============================================

    BLOCKED_WRITE_EXTENSIONS = {
        ".exe",
        ".dll",
        ".bat",
        ".cmd",
        ".ps1",
        ".sh",
    }

    def __init__(
        self,
        workspace_root: Optional[str] = None,
        enable_audit: bool = True,
    ):

        self.workspace_root = (
            Path(
                workspace_root
                or os.getcwd()
            )
            .resolve()
        )

        self.enable_audit = (
            enable_audit
        )

        self._allowed_roots = [
            self.workspace_root
        ]

    # =====================================================
    # READ RESOLVER
    # =====================================================

    def resolve_for_read(
        self,
        path: str,
        allow_sensitive: bool = False,
    ) -> Path:

        resolved = self._resolve_path(
            path=path,
            operation=PathOperation.READ,
        )

        if (
            not allow_sensitive
            and self.is_sensitive_path(
                resolved
            )
        ):

            raise PermissionError(
                f"Sensitive path blocked: {resolved}"
            )

        return resolved

    # =====================================================
    # WRITE RESOLVER
    # =====================================================

    def resolve_for_write(
        self,
        path: str,
    ) -> Path:

        resolved = self._resolve_path(
            path=path,
            operation=PathOperation.WRITE,
        )

        if (
            resolved.suffix.lower()
            in self.BLOCKED_WRITE_EXTENSIONS
        ):

            raise PermissionError(
                f"Executable write blocked: {resolved}"
            )

        return resolved

    # =====================================================
    # DELETE RESOLVER
    # =====================================================

    def resolve_for_delete(
        self,
        path: str,
    ) -> Path:

        resolved = self._resolve_path(
            path=path,
            operation=PathOperation.DELETE,
        )

        if self.is_sensitive_path(
            resolved
        ):

            raise PermissionError(
                f"Sensitive delete blocked: {resolved}"
            )

        return resolved

    # =====================================================
    # SCAN RESOLVER
    # =====================================================

    def resolve_for_scan(
        self,
        path: str,
    ) -> Path:

        return self._resolve_path(
            path=path,
            operation=PathOperation.SCAN,
        )

    # =====================================================
    # CREATE RESOLVER
    # =====================================================

    def resolve_for_create(
        self,
        path: str,
    ) -> Path:

        return self._resolve_path(
            path=path,
            operation=PathOperation.CREATE,
        )

    # =====================================================
    # CORE RESOLVER
    # =====================================================

    def _resolve_path(
        self,
        path: str,
        operation: PathOperation,
    ) -> Path:

        # =============================================
        # NULL BYTE CHECK
        # =============================================

        if "\x00" in path:

            raise ValueError(
                "Null byte detected in path"
            )

        # =============================================
        # MAX LENGTH CHECK
        # =============================================

        if len(path) > self.MAX_PATH_LENGTH:

            raise ValueError(
                "Path length exceeded"
            )

        # =============================================
        # BLOCK URLS
        # =============================================

        if "://" in path:

            parsed = urlparse(path)

            raise ValueError(
                f"URL paths blocked: {parsed.scheme}"
            )

        # =============================================
        # NORMALIZE
        # =============================================

        normalized = self.normalize_path(
            path
        )

        input_path = Path(normalized)

        # =============================================
        # BLOCK TRAVERSAL
        # =============================================

        if ".." in input_path.parts:

            raise PermissionError(
                f"Path traversal blocked: {path}"
            )

        # =============================================
        # RESOLVE
        # =============================================

        if input_path.is_absolute():

            candidate = input_path

        else:

            candidate = (
                self.workspace_root
                / input_path
            )

        # =============================================
        # SAFE SYMLINK VALIDATION
        # =============================================

        self._validate_symlinks(
            candidate
        )

        resolved = candidate.resolve()

        # =============================================
        # SANDBOX VALIDATION
        # =============================================

        self._validate_path(
            resolved
        )

        # =============================================
        # AUDIT LOG
        # =============================================

        self._audit(
            operation=operation,
            original=path,
            resolved=resolved,
        )

        return resolved

    # =====================================================
    # SYMLINK VALIDATION
    # =====================================================

    def _validate_symlinks(
        self,
        path: Path,
    ):

        current = Path(
            path.anchor
        ) if path.is_absolute() else Path.cwd()

        for part in path.parts:

            if part in {
                "",
                path.anchor,
            }:
                continue

            current = current / part

            if current.exists() and current.is_symlink():

                target = (
                    current.resolve()
                )

                self._validate_path(
                    target
                )

    # =====================================================
    # PATH INFO
    # =====================================================

    def get_path_info(
        self,
        path: str,
    ) -> PathInfo:

        resolved = self._resolve_path(
            path,
            PathOperation.READ,
        )

        try:

            relative = resolved.relative_to(
                self.workspace_root
            )

            relative_str = str(relative)

        except ValueError:

            relative_str = str(resolved)

        exists = resolved.exists()

        category = self._categorize_path(
            resolved
        )

        return PathInfo(
            absolute_path=str(resolved),
            relative_path=relative_str,

            exists=exists,

            is_file=(
                resolved.is_file()
                if exists else False
            ),

            is_directory=(
                resolved.is_dir()
                if exists else False
            ),

            is_symlink=(
                resolved.is_symlink()
                if exists else False
            ),

            is_readable=(
                os.access(
                    resolved,
                    os.R_OK
                )
                if exists else False
            ),

            is_writable=(
                os.access(
                    resolved,
                    os.W_OK
                )
                if exists else False
            ),

            parent=str(resolved.parent),

            name=resolved.name,
            stem=resolved.stem,

            extension=(
                resolved.suffix
                if resolved.suffix
                else None
            ),

            category=category,
        )

    # =====================================================
    # PATH CATEGORY
    # =====================================================

    def _categorize_path(
        self,
        path: Path,
    ) -> PathCategory:

        extension = (
            path.suffix.lower()
        )

        parts = set(path.parts)

        if parts & self.SENSITIVE_DIRS:
            return PathCategory.SENSITIVE

        if parts & self.DEPENDENCY_DIRS:
            return PathCategory.DEPENDENCY

        if parts & self.GENERATED_DIRS:
            return PathCategory.GENERATED

        if parts & self.CACHE_DIRS:
            return PathCategory.CACHE

        if extension in self.SOURCE_EXTENSIONS:
            return PathCategory.SOURCE

        if extension in self.CONFIG_EXTENSIONS:
            return PathCategory.CONFIG

        if extension in self.DOC_EXTENSIONS:
            return PathCategory.DOCUMENTATION

        if extension in self.ASSET_EXTENSIONS:
            return PathCategory.ASSET

        if (
            extension == ".tmp"
            or "tmp" in path.parts
        ):
            return PathCategory.TEMP

        return PathCategory.UNKNOWN

    # =====================================================
    # SENSITIVE CHECK
    # =====================================================

    def is_sensitive_path(
        self,
        path: Path,
    ) -> bool:

        return (
            self._categorize_path(path)
            == PathCategory.SENSITIVE
        )

    # =====================================================
    # SAFE JOIN
    # =====================================================

    def join_paths(
        self,
        *parts: str,
    ) -> str:

        if not parts:
            return str(self.workspace_root)

        cleaned_parts = []

        for part in parts:

            if "\x00" in part:

                raise ValueError(
                    "Null byte detected"
                )

            if ".." in Path(part).parts:

                raise PermissionError(
                    f"Traversal blocked: {part}"
                )

            clean = re.sub(
                r'[<>:"|?*\x00-\x1f]',
                '',
                part,
            )

            clean = clean.strip("/\\")

            if clean:
                cleaned_parts.append(clean)

        result = self.workspace_root.joinpath(
            *cleaned_parts
        )

        self._validate_path(
            result.resolve()
        )

        return str(result)

    # =====================================================
    # COMMON ANCESTOR
    # =====================================================

    def get_common_ancestor(
        self,
        paths: List[str],
    ) -> str:

        if not paths:
            return str(self.workspace_root)

        resolved = [
            self._resolve_path(
                p,
                PathOperation.READ,
            )
            for p in paths
        ]

        common = Path(
            os.path.commonpath(
                resolved
            )
        )

        return str(common)

    # =====================================================
    # VALIDATE ROOT
    # =====================================================

    def _validate_path(
        self,
        path: Path,
    ):

        resolved = path.resolve()

        normalized_resolved = (
            os.path.normcase(
                str(resolved)
            )
        )

        for allowed in self._allowed_roots:

            normalized_allowed = (
                os.path.normcase(
                    str(
                        allowed.resolve()
                    )
                )
            )

            if normalized_resolved.startswith(
                normalized_allowed
            ):
                return

        raise PermissionError(
            f"Access denied: {path}"
        )

    # =====================================================
    # NORMALIZER
    # =====================================================

    def normalize_path(
        self,
        path: str,
    ) -> str:

        normalized = (
            os.path.normpath(path)
        )

        return normalized.replace(
            "\\",
            "/"
        )

    # =====================================================
    # VALID FILENAME
    # =====================================================

    def is_valid_filename(
        self,
        filename: str,
    ) -> bool:

        reserved = {
            "CON",
            "PRN",
            "AUX",
            "NUL",
            "COM1",
            "COM2",
            "COM3",
            "COM4",
            "COM5",
            "COM6",
            "COM7",
            "COM8",
            "COM9",
            "LPT1",
            "LPT2",
            "LPT3",
            "LPT4",
            "LPT5",
            "LPT6",
            "LPT7",
            "LPT8",
            "LPT9",
        }

        if filename.upper() in reserved:
            return False

        invalid_chars = '<>:"/\\|?*'

        if any(
            c in filename
            for c in invalid_chars
        ):
            return False

        if (
            filename.rstrip(". ")
            != filename
        ):
            return False

        return True

    # =====================================================
    # SANITIZER
    # =====================================================

    def sanitize_filename(
        self,
        filename: str,
    ) -> str:

        invalid_chars = '<>:"/\\|?*'

        for char in invalid_chars:

            filename = filename.replace(
                char,
                "_"
            )

        filename = ''.join(
            c for c in filename
            if ord(c) >= 32
        )

        filename = filename.rstrip(". ")

        if len(filename) > 255:

            name, ext = os.path.splitext(
                filename
            )

            filename = (
                name[:255 - len(ext)]
                + ext
            )

        if not filename:
            filename = "unnamed"

        if not self.is_valid_filename(
            filename
        ):

            filename = (
                f"_{filename}_"
            )

        return filename

    # =====================================================
    # ADD ROOT
    # =====================================================

    def add_allowed_root(
        self,
        path: str,
    ):

        resolved = Path(path).resolve()

        if not resolved.is_dir():

            raise NotADirectoryError(
                f"Not a directory: {path}"
            )

        self._allowed_roots.append(
            resolved
        )

    # =====================================================
    # AUDIT LOGGER
    # =====================================================

    def _audit(
        self,
        operation: PathOperation,
        original: str,
        resolved: Path,
    ):

        if not self.enable_audit:
            return

        logger.info(
            "[PATH AUDIT] "
            f"operation={operation.value} "
            f"original='{original}' "
            f"resolved='{resolved}'"
        )