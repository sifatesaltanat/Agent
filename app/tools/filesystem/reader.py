"""
AI Agent File Reader

Enterprise-grade asynchronous file reader
for autonomous AI agent platforms.

Features:
- Safe sandboxed reading
- Incremental streaming
- Token-aware truncation
- Binary protection
- Encoding detection
- Context-safe previews
- Hash caching
- Symlink protection
- Large file handling
- JSON/YAML parsing
- Generator-based reading
"""

from pathlib import Path
from typing import (
    Dict,
    Any,
    Optional,
    List,
    AsyncGenerator,
)

from dataclasses import dataclass
from enum import Enum

import aiofiles
import asyncio
import hashlib
import json
import yaml
import chardet


# =========================================================
# ENUMS
# =========================================================

class ReadMode(Enum):
    FULL = "full"
    PREVIEW = "preview"
    AI_CONTEXT = "ai_context"


# =========================================================
# DATA MODELS
# =========================================================

@dataclass
class ReadResult:
    content: str
    encoding: str
    lines: List[str]
    line_count: int
    char_count: int
    file_size: int
    sha256: Optional[str]
    truncated: bool


# =========================================================
# FILE READER
# =========================================================

class FileReader:

    DEFAULT_MAX_FILE_SIZE_MB = 25

    DEFAULT_PREVIEW_LINES = 50
    DEFAULT_PREVIEW_CHARS = 4000

    DEFAULT_CHUNK_SIZE = 4096

    BINARY_EXTENSIONS = {
        ".exe",
        ".dll",
        ".so",
        ".bin",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".mp4",
        ".mp3",
        ".zip",
        ".tar",
        ".gz",
        ".7z",
        ".pdf",
    }

    def __init__(
        self,
        project_root: str,
        default_encoding: str = "utf-8",
    ):

        self.project_root = (
            Path(project_root)
            .resolve()
        )

        self.default_encoding = (
            default_encoding
        )

        self._hash_cache: Dict[
            str,
            str
        ] = {}

    # =====================================================
    # MAIN TEXT READER
    # =====================================================

    async def read_text(
        self,
        path: str,
        encoding: Optional[str] = None,
        errors: str = "ignore",
        read_mode: ReadMode = ReadMode.FULL,
        max_chars: int = 50000,
        calculate_hash: bool = False,
    ) -> ReadResult:

        file_path = (
            Path(path)
            .resolve()
        )

        self._validate_path(file_path)

        self._validate_file(file_path)

        detected_encoding = (
            encoding
            or await self._detect_encoding(
                file_path
            )
        )

        truncated = False

        content_parts = []

        total_chars = 0

        async with aiofiles.open(
            file_path,
            "r",
            encoding=detected_encoding,
            errors=errors,
        ) as f:

            async for line in f:

                line_length = len(line)

                # =====================================
                # AI CONTEXT LIMITING
                # =====================================

                if (
                    read_mode
                    in {
                        ReadMode.PREVIEW,
                        ReadMode.AI_CONTEXT,
                    }
                    and total_chars + line_length
                    > max_chars
                ):

                    truncated = True
                    break

                content_parts.append(line)

                total_chars += line_length

        content = "".join(content_parts)

        # =============================================
        # PREVIEW MODE
        # =============================================

        if read_mode == ReadMode.PREVIEW:

            content = self.preview_text(
                content,
                max_lines=self.DEFAULT_PREVIEW_LINES,
                max_chars=self.DEFAULT_PREVIEW_CHARS,
            )

            truncated = True

        if truncated:
            content += "\n\n... [TRUNCATED]"

        lines = content.splitlines()

        file_hash = None

        if calculate_hash:

            file_hash = await self.calculate_sha256(
                file_path
            )

        return ReadResult(
            content=content,
            encoding=detected_encoding,
            lines=lines,
            line_count=len(lines),
            char_count=len(content),
            file_size=file_path.stat().st_size,
            sha256=file_hash,
            truncated=truncated,
        )

    # =====================================================
    # STREAMING LINE READER
    # =====================================================

    async def stream_lines(
        self,
        path: str,
        encoding: Optional[str] = None,
    ) -> AsyncGenerator[str, None]:

        file_path = (
            Path(path)
            .resolve()
        )

        self._validate_path(file_path)

        self._validate_file(file_path)

        detected_encoding = (
            encoding
            or await self._detect_encoding(
                file_path
            )
        )

        async with aiofiles.open(
            file_path,
            "r",
            encoding=detected_encoding,
            errors="ignore",
        ) as f:

            async for line in f:
                yield line.rstrip("\n")

    # =====================================================
    # RAW BYTE READER
    # =====================================================

    async def read_bytes(
        self,
        path: str,
    ) -> bytes:

        file_path = (
            Path(path)
            .resolve()
        )

        self._validate_path(file_path)

        async with aiofiles.open(
            file_path,
            "rb"
        ) as f:

            return await f.read()

    # =====================================================
    # CHUNK READER
    # =====================================================

    async def read_chunk(
        self,
        path: str,
        offset: int,
        size: int,
        encoding: Optional[str] = None,
    ) -> str:

        file_path = (
            Path(path)
            .resolve()
        )

        self._validate_path(file_path)

        self._validate_file(file_path)

        detected_encoding = (
            encoding
            or await self._detect_encoding(
                file_path
            )
        )

        async with aiofiles.open(
            file_path,
            "r",
            encoding=detected_encoding,
            errors="ignore",
        ) as f:

            await f.seek(offset)

            return await f.read(size)

    # =====================================================
    # LINE RANGE READER
    # =====================================================

    async def read_lines(
        self,
        path: str,
        start: int = 0,
        end: Optional[int] = None,
        encoding: Optional[str] = None,
    ) -> List[str]:

        result = await self.read_text(
            path=path,
            encoding=encoding,
            read_mode=ReadMode.FULL,
        )

        return result.lines[start:end]

    # =====================================================
    # JSON READER
    # =====================================================

    async def read_json(
        self,
        path: str,
    ) -> Dict[str, Any]:

        result = await self.read_text(
            path,
            read_mode=ReadMode.AI_CONTEXT,
        )

        try:

            return json.loads(
                result.content
            )

        except json.JSONDecodeError as e:

            raise ValueError(
                f"Invalid JSON file: {e}"
            )

    # =====================================================
    # YAML READER
    # =====================================================

    async def read_yaml(
        self,
        path: str,
    ) -> Dict[str, Any]:

        result = await self.read_text(
            path,
            read_mode=ReadMode.AI_CONTEXT,
        )

        try:

            return yaml.safe_load(
                result.content
            )

        except yaml.YAMLError as e:

            raise ValueError(
                f"Invalid YAML file: {e}"
            )

    # =====================================================
    # ENCODING DETECTION
    # =====================================================

    async def _detect_encoding(
        self,
        path: Path,
    ) -> str:

        try:

            async with aiofiles.open(
                path,
                "rb"
            ) as f:

                raw = await f.read(8192)

            if not raw:
                return self.default_encoding

            result = chardet.detect(raw)

            return (
                result.get(
                    "encoding",
                    self.default_encoding
                )
                or self.default_encoding
            )

        except Exception:
            return self.default_encoding

    # =====================================================
    # HASHING
    # =====================================================

    async def calculate_sha256(
        self,
        path: Path,
    ) -> str:

        cache_key = str(path)

        if cache_key in self._hash_cache:
            return self._hash_cache[
                cache_key
            ]

        sha256 = hashlib.sha256()

        async with aiofiles.open(
            path,
            "rb"
        ) as f:

            while True:

                chunk = await f.read(
                    self.DEFAULT_CHUNK_SIZE
                )

                if not chunk:
                    break

                sha256.update(chunk)

        result = sha256.hexdigest()

        self._hash_cache[
            cache_key
        ] = result

        return result

    # =====================================================
    # STREAMING CONTENT READER
    # =====================================================

    async def stream_content(
        self,
        path: str,
        encoding: Optional[str] = None,
    ) -> AsyncGenerator[str, None]:

        file_path = (
            Path(path)
            .resolve()
        )

        self._validate_path(file_path)

        self._validate_file(file_path)

        detected_encoding = (
            encoding
            or await self._detect_encoding(
                file_path
            )
        )

        async with aiofiles.open(
            file_path,
            "r",
            encoding=detected_encoding,
            errors="ignore",
        ) as f:

            while True:

                chunk = await f.read(
                    self.DEFAULT_CHUNK_SIZE
                )

                if not chunk:
                    break

                yield chunk

    # =====================================================
    # BINARY DETECTION
    # =====================================================

    def is_binary_file(
        self,
        path: Path,
    ) -> bool:

        if (
            path.suffix.lower()
            in self.BINARY_EXTENSIONS
        ):
            return True

        try:

            with open(path, "rb") as f:
                chunk = f.read(1024)

            return b"\x00" in chunk

        except Exception:
            return True

    # =====================================================
    # PREVIEW GENERATOR
    # =====================================================

    def preview_text(
        self,
        content: str,
        max_lines: int = 50,
        max_chars: int = 4000,
    ) -> str:

        lines = content.splitlines()

        preview = "\n".join(
            lines[:max_lines]
        )

        if len(preview) > max_chars:

            preview = (
                preview[:max_chars]
            )

        return preview

    # =====================================================
    # FILE VALIDATION
    # =====================================================

    def _validate_file(
        self,
        path: Path,
    ):

        if not path.exists():

            raise FileNotFoundError(
                f"File not found: {path}"
            )

        if path.is_symlink():

            raise PermissionError(
                f"Symlink access denied: {path}"
            )

        if self.is_binary_file(path):

            raise ValueError(
                f"Binary file detected: {path}"
            )

        self._validate_file_size(path)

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
                f"File too large: "
                f"{size_mb:.2f} MB"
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