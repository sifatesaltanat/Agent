"""
AI Agent File Writer

Enterprise-grade asynchronous file writer
for autonomous AI agent platforms.

Features:
- Safe atomic writing
- Sandbox path validation
- Backup support
- Append mode
- JSON/YAML writing
- Auto directory creation
- Rollback-safe operations
- Hash generation
- Write validation
- Binary-safe writing
"""

from pathlib import Path
from typing import (
    Dict,
    Any,
    Optional,
    List,
)

from dataclasses import dataclass
from enum import Enum
from datetime import datetime

import aiofiles
import tempfile
import shutil
import hashlib
import json
import yaml


# =========================================================
# ENUMS
# =========================================================

class WriteMode(Enum):
    OVERWRITE = "overwrite"
    APPEND = "append"


# =========================================================
# DATA MODELS
# =========================================================

@dataclass
class WriteResult:
    path: Path
    bytes_written: int
    created: bool
    backup_created: bool
    sha256: Optional[str]
    timestamp: str


# =========================================================
# FILE WRITER
# =========================================================

class FileWriter:

    DEFAULT_MAX_FILE_SIZE_MB = 50

    BINARY_EXTENSIONS = {
        ".exe",
        ".dll",
        ".so",
        ".bin",
    }

    def __init__(
        self,
        project_root: str,
        default_encoding: str = "utf-8",
        backup_enabled: bool = True,
    ):

        self.project_root = (
            Path(project_root)
            .resolve()
        )

        self.default_encoding = (
            default_encoding
        )

        self.backup_enabled = (
            backup_enabled
        )

    # =====================================================
    # MAIN TEXT WRITER
    # =====================================================

    async def write_text(
        self,
        path: str,
        content: str,
        encoding: Optional[str] = None,
        atomic: bool = True,
        create_backup: bool = True,
        calculate_hash: bool = False,
    ) -> WriteResult:

        file_path = (
            Path(path)
            .resolve()
        )

        self._validate_path(file_path)

        self._validate_extension(file_path)

        file_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        created = not file_path.exists()

        backup_created = False

        enc = (
            encoding
            or self.default_encoding
        )

        # =============================================
        # CREATE BACKUP
        # =============================================

        if (
            file_path.exists()
            and create_backup
            and self.backup_enabled
        ):

            await self._create_backup(
                file_path
            )

            backup_created = True

        # =============================================
        # WRITE FILE
        # =============================================

        if atomic:

            bytes_written = (
                await self._atomic_write(
                    file_path=file_path,
                    content=content,
                    encoding=enc,
                )
            )

        else:

            async with aiofiles.open(
                file_path,
                "w",
                encoding=enc,
            ) as f:

                await f.write(content)

            bytes_written = len(
                content.encode(enc)
            )

        self._validate_file_size(
            file_path
        )

        sha256 = None

        if calculate_hash:

            sha256 = (
                await self.calculate_sha256(
                    file_path
                )
            )

        return WriteResult(
            path=file_path,
            bytes_written=bytes_written,
            created=created,
            backup_created=backup_created,
            sha256=sha256,
            timestamp=datetime.utcnow().isoformat(),
        )

    # =====================================================
    # BYTE WRITER
    # =====================================================

    async def write_bytes(
        self,
        path: str,
        content: bytes,
        atomic: bool = True,
    ) -> WriteResult:

        file_path = (
            Path(path)
            .resolve()
        )

        self._validate_path(file_path)

        file_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        created = not file_path.exists()

        if atomic:

            fd, tmp_path = tempfile.mkstemp(
                dir=file_path.parent,
                suffix=".tmp",
            )

            try:

                with open(
                    fd,
                    "wb"
                ) as f:

                    f.write(content)

                shutil.move(
                    tmp_path,
                    file_path
                )

            except Exception:

                Path(tmp_path).unlink(
                    missing_ok=True
                )

                raise

        else:

            async with aiofiles.open(
                file_path,
                "wb"
            ) as f:

                await f.write(content)

        self._validate_file_size(
            file_path
        )

        return WriteResult(
            path=file_path,
            bytes_written=len(content),
            created=created,
            backup_created=False,
            sha256=None,
            timestamp=datetime.utcnow().isoformat(),
        )

    # =====================================================
    # APPEND TEXT
    # =====================================================

    async def append_text(
        self,
        path: str,
        content: str,
        encoding: Optional[str] = None,
    ) -> WriteResult:

        file_path = (
            Path(path)
            .resolve()
        )

        self._validate_path(file_path)

        enc = (
            encoding
            or self.default_encoding
        )

        async with aiofiles.open(
            file_path,
            "a",
            encoding=enc,
        ) as f:

            await f.write(content)

        self._validate_file_size(
            file_path
        )

        return WriteResult(
            path=file_path,
            bytes_written=len(
                content.encode(enc)
            ),
            created=not file_path.exists(),
            backup_created=False,
            sha256=None,
            timestamp=datetime.utcnow().isoformat(),
        )

    # =====================================================
    # WRITE LINES
    # =====================================================

    async def write_lines(
        self,
        path: str,
        lines: List[str],
        line_ending: str = "\n",
        encoding: Optional[str] = None,
    ) -> WriteResult:

        content = line_ending.join(
            str(line)
            for line in lines
        )

        return await self.write_text(
            path=path,
            content=content,
            encoding=encoding,
        )

    # =====================================================
    # JSON WRITER
    # =====================================================

    async def write_json(
        self,
        path: str,
        data: Dict[str, Any],
        indent: int = 2,
        sort_keys: bool = True,
    ) -> WriteResult:

        content = json.dumps(
            data,
            indent=indent,
            sort_keys=sort_keys,
            ensure_ascii=False,
        )

        return await self.write_text(
            path=path,
            content=content,
        )

    # =====================================================
    # YAML WRITER
    # =====================================================

    async def write_yaml(
        self,
        path: str,
        data: Dict[str, Any],
    ) -> WriteResult:

        content = yaml.dump(
            data,
            allow_unicode=True,
            sort_keys=False,
        )

        return await self.write_text(
            path=path,
            content=content,
        )

    # =====================================================
    # ATOMIC WRITER
    # =====================================================

    async def _atomic_write(
        self,
        file_path: Path,
        content: str,
        encoding: str,
    ) -> int:

        fd, tmp_path = tempfile.mkstemp(
            dir=file_path.parent,
            suffix=".tmp",
        )

        try:

            async with aiofiles.open(
                fd,
                "w",
                encoding=encoding,
            ) as f:

                await f.write(content)

            shutil.move(
                tmp_path,
                file_path
            )

        except Exception:

            Path(tmp_path).unlink(
                missing_ok=True
            )

            raise

        return len(
            content.encode(encoding)
        )

    # =====================================================
    # BACKUP CREATOR
    # =====================================================

    async def _create_backup(
        self,
        path: Path,
    ):

        backup_dir = (
            self.project_root
            / ".ai_backups"
        )

        backup_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

        timestamp = datetime.utcnow().strftime(
            "%Y%m%d_%H%M%S"
        )

        backup_path = (
            backup_dir
            / f"{path.name}.{timestamp}.bak"
        )

        shutil.copy2(
            path,
            backup_path,
        )

    # =====================================================
    # HASHING
    # =====================================================

    async def calculate_sha256(
        self,
        path: Path,
    ) -> str:

        sha256 = hashlib.sha256()

        async with aiofiles.open(
            path,
            "rb"
        ) as f:

            while True:

                chunk = await f.read(4096)

                if not chunk:
                    break

                sha256.update(chunk)

        return sha256.hexdigest()

    # =====================================================
    # HEADER GENERATOR
    # =====================================================

    def add_header(
        self,
        content: str,
        header_text: str,
        comment_char: str = "#",
    ) -> str:

        timestamp = (
            datetime.utcnow()
            .isoformat()
        )

        header = (
            f"{comment_char} "
            f"{header_text}\n"
            f"{comment_char} "
            f"Generated: {timestamp}\n\n"
        )

        return header + content

    # =====================================================
    # FILE SIZE VALIDATION
    # =====================================================

    def _validate_file_size(
        self,
        path: Path,
    ):

        size_mb = (
            path.stat().st_size
            / (1024 * 1024)
        )

        if (
            size_mb
            > self.DEFAULT_MAX_FILE_SIZE_MB
        ):

            raise ValueError(
                f"File exceeds limit: "
                f"{size_mb:.2f} MB"
            )

    # =====================================================
    # EXTENSION VALIDATION
    # =====================================================

    def _validate_extension(
        self,
        path: Path,
    ):

        if (
            path.suffix.lower()
            in self.BINARY_EXTENSIONS
        ):

            raise ValueError(
                f"Binary write blocked: {path}"
            )

    # =====================================================
    # PATH VALIDATION
    # =====================================================

    def _validate_path(
        self,
        path: Path,
    ):

        resolved = path.resolve()

        if not str(resolved).startswith(
            str(self.project_root)
        ):

            raise PermissionError(
                f"Access denied: {resolved}"
            )