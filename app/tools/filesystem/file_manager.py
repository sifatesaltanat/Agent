"""
AI Agent File Manager

Enterprise-grade filesystem orchestration layer
for autonomous AI agent platforms.

Features:
- Centralized filesystem orchestration
- Policy-aware execution
- Persistent audit logging
- Transaction-ready architecture
- Safe async filesystem operations
- Dry-run safety mode
- Streaming support
- Backup coordination
- Agent-aware permissions
- Context-aware operations
"""

from pathlib import Path
from typing import (
    Optional,
    List,
    Dict,
    Any,
    AsyncGenerator,
)

from dataclasses import (
    dataclass,
    field,
)

from enum import Enum
from datetime import (
    datetime,
    UTC,
)

import asyncio
import uuid
import json
import shutil


# =========================================================
# INTERNAL MODULES
# =========================================================

from .path_manager import (
    PathManager,
    PathInfo,
)

from .reader import (
    FileReader,
    ReadResult,
    ReadMode,
)

from .writer import (
    FileWriter,
)

from .editor import (
    FileEditor,
    EditOperation,
    EditResult,
)

from .scanner import (
    FileScanner,
    ScanResult,
    ScanMode,
)

from .backup_manager import (
    BackupManager,
)

from .permissions import (
    PermissionManager,
)


# =========================================================
# ENUMS
# =========================================================

class OperationStatus(Enum):
    SUCCESS = "success"
    FAILED = "failed"
    BLOCKED = "blocked"
    DRY_RUN = "dry_run"


# =========================================================
# RESULT MODEL
# =========================================================

@dataclass
class FileOperationResult:

    operation_id: str

    success: bool

    status: OperationStatus

    action: str

    path: str

    message: str

    timestamp: str

    agent_id: Optional[str] = None

    metadata: Dict[str, Any] = field(
        default_factory=dict
    )


# =========================================================
# FILE MANAGER
# =========================================================

class FileManager:

    """
    Centralized AI-agent filesystem engine.
    """

    MAX_DELETE_FILES = 10000

    MAX_WRITE_SIZE_MB = 25

    def __init__(
        self,
        workspace_root: str,
        enable_backups: bool = True,
        enable_permissions: bool = True,
        enable_audit: bool = True,
    ):

        self.workspace_root = (
            Path(workspace_root)
            .resolve()
        )

        self.enable_audit = (
            enable_audit
        )

        self._initialized = False

        # =============================================
        # SUBSYSTEMS
        # =============================================

        self.paths = PathManager(
            workspace_root=str(
                self.workspace_root
            )
        )

        self.reader = FileReader(
            project_root=str(
                self.workspace_root
            )
        )

        self.writer = FileWriter(
            project_root=str(
                self.workspace_root
            ),
            backup_enabled=enable_backups,
        )

        self.editor = FileEditor()

        self.scanner = FileScanner()

        self.backup = (
            BackupManager()
            if enable_backups
            else None
        )

        self.permissions = (
            PermissionManager()
            if enable_permissions
            else None
        )

        # =============================================
        # AUDIT LOG
        # =============================================

        self.audit_log_path = (
            self.workspace_root
            / ".ai_audit"
            / "filesystem.jsonl"
        )

    # =====================================================
    # ASYNC CONTEXT MANAGER
    # =====================================================

    async def __aenter__(self):

        await self.initialize()

        return self

    async def __aexit__(
        self,
        exc_type,
        exc,
        tb,
    ):

        return False

    # =====================================================
    # INITIALIZER
    # =====================================================

    async def initialize(self):

        if self.backup:
            await self.backup.initialize()

        self.audit_log_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        self._initialized = True

    # =====================================================
    # INITIALIZATION CHECK
    # =====================================================

    def _require_initialized(self):

        if not self._initialized:

            raise RuntimeError(
                "FileManager.initialize() "
                "was never awaited"
            )

    # =====================================================
    # READ
    # =====================================================

    async def read(
        self,
        path: str,
        read_mode: ReadMode = ReadMode.AI_CONTEXT,
        encoding: Optional[str] = None,
        max_chars: int = 50000,
        timeout: Optional[int] = None,
        agent_id: Optional[str] = None,
    ) -> ReadResult:

        self._require_initialized()

        resolved = (
            self.paths.resolve_for_read(
                path
            )
        )

        self._validate_read_access(
            str(resolved),
            agent_id,
        )

        coro = self.reader.read_text(
            path=str(resolved),
            encoding=encoding,
            read_mode=read_mode,
            max_chars=max_chars,
        )

        if timeout:

            return await asyncio.wait_for(
                coro,
                timeout=timeout,
            )

        return await coro

    # =====================================================
    # WRITE
    # =====================================================

    async def write(
        self,
        path: str,
        content: str,
        encoding: Optional[str] = None,
        create_backup: bool = True,
        dry_run: bool = False,
        timeout: Optional[int] = None,
        agent_id: Optional[str] = None,
    ) -> FileOperationResult:

        self._require_initialized()

        operation_id = str(
            uuid.uuid4()
        )

        try:

            resolved = (
                self.paths.resolve_for_write(
                    path
                )
            )

            self._validate_write_access(
                str(resolved),
                agent_id,
            )

            self._validate_write_size(
                content
            )

            # =========================================
            # DRY RUN
            # =========================================

            if dry_run:

                result = FileOperationResult(
                    operation_id=operation_id,

                    success=True,

                    status=OperationStatus.DRY_RUN,

                    action="write",

                    path=str(resolved),

                    message=(
                        "Dry-run successful"
                    ),

                    timestamp=self._timestamp(),

                    agent_id=agent_id,

                    metadata={
                        "would_write": True,
                        "backup_required":
                            create_backup,

                        "content_size":
                            len(content),
                    }
                )

                await self._audit_log(
                    result
                )

                return result

            # =========================================
            # REAL WRITE
            # =========================================

            coro = self.writer.write_text(
                path=str(resolved),
                content=content,
                encoding=encoding,
                create_backup=create_backup,
                calculate_hash=True,
            )

            if timeout:

                write_result = (
                    await asyncio.wait_for(
                        coro,
                        timeout=timeout,
                    )
                )

            else:

                write_result = await coro

            result = FileOperationResult(
                operation_id=operation_id,

                success=True,

                status=OperationStatus.SUCCESS,

                action="write",

                path=str(resolved),

                message=(
                    "Write completed"
                ),

                timestamp=self._timestamp(),

                agent_id=agent_id,

                metadata={
                    "bytes_written":
                        write_result.bytes_written,

                    "backup_created":
                        write_result.backup_created,

                    "sha256":
                        write_result.sha256,
                }
            )

            await self._audit_log(
                result
            )

            return result

        except Exception as e:

            result = FileOperationResult(
                operation_id=operation_id,

                success=False,

                status=OperationStatus.FAILED,

                action="write",

                path=path,

                message=str(e),

                timestamp=self._timestamp(),

                agent_id=agent_id,
            )

            await self._audit_log(
                result
            )

            return result

    # =====================================================
    # EDIT
    # =====================================================

    async def edit(
        self,
        path: str,
        operations: List[EditOperation],
        create_backup: bool = True,
        dry_run: bool = False,
        agent_id: Optional[str] = None,
    ) -> FileOperationResult:

        self._require_initialized()

        operation_id = str(
            uuid.uuid4()
        )

        try:

            resolved = (
                self.paths.resolve_for_write(
                    path
                )
            )

            self._validate_write_access(
                str(resolved),
                agent_id,
            )

            if dry_run:

                result = FileOperationResult(
                    operation_id=operation_id,

                    success=True,

                    status=OperationStatus.DRY_RUN,

                    action="edit",

                    path=str(resolved),

                    message=(
                        "Edit dry-run completed"
                    ),

                    timestamp=self._timestamp(),

                    agent_id=agent_id,

                    metadata={
                        "operations":
                            len(operations),
                    }
                )

                await self._audit_log(
                    result
                )

                return result

            if (
                create_backup
                and self.backup
            ):

                await self.backup.create_backup(
                    str(resolved)
                )

            edit_result = (
                await self.editor.edit_file(
                    str(resolved),
                    operations,
                    self.reader,
                    self.writer,
                )
            )

            result = FileOperationResult(
                operation_id=operation_id,

                success=True,

                status=OperationStatus.SUCCESS,

                action="edit",

                path=str(resolved),

                message=(
                    "Edit completed"
                ),

                timestamp=self._timestamp(),

                agent_id=agent_id,

                metadata={
                    "operations":
                        len(operations),

                    "modified":
                        edit_result.modified,
                }
            )

            await self._audit_log(
                result
            )

            return result

        except Exception as e:

            result = FileOperationResult(
                operation_id=operation_id,

                success=False,

                status=OperationStatus.FAILED,

                action="edit",

                path=path,

                message=str(e),

                timestamp=self._timestamp(),

                agent_id=agent_id,
            )

            await self._audit_log(
                result
            )

            return result

    # =====================================================
    # DELETE
    # =====================================================

    async def delete(
        self,
        path: str,
        recursive: bool = False,
        create_backup: bool = True,
        dry_run: bool = False,
        timeout: Optional[int] = None,
        agent_id: Optional[str] = None,
    ) -> FileOperationResult:

        self._require_initialized()

        operation_id = str(
            uuid.uuid4()
        )

        try:

            resolved = (
                self.paths.resolve_for_delete(
                    path
                )
            )

            self._validate_write_access(
                str(resolved),
                agent_id,
            )

            if not resolved.exists():

                raise FileNotFoundError(
                    f"Path not found: {resolved}"
                )

            # =========================================
            # DELETE SAFETY
            # =========================================

            if (
                resolved.is_dir()
                and recursive
            ):

                file_count = sum(
                    1
                    for _ in resolved.rglob("*")
                )

                if (
                    file_count
                    > self.MAX_DELETE_FILES
                ):

                    raise PermissionError(
                        "Directory exceeds "
                        "safe delete limit"
                    )

            # =========================================
            # DRY RUN
            # =========================================

            if dry_run:

                result = FileOperationResult(
                    operation_id=operation_id,

                    success=True,

                    status=OperationStatus.DRY_RUN,

                    action="delete",

                    path=str(resolved),

                    message=(
                        "Delete dry-run completed"
                    ),

                    timestamp=self._timestamp(),

                    agent_id=agent_id,

                    metadata={
                        "would_delete": True,
                        "recursive": recursive,
                    }
                )

                await self._audit_log(
                    result
                )

                return result

            # =========================================
            # BACKUP
            # =========================================

            if (
                create_backup
                and self.backup
            ):

                await self.backup.create_backup(
                    str(resolved)
                )

            # =========================================
            # DELETE EXECUTION
            # =========================================

            if resolved.is_dir():

                if not recursive:

                    raise PermissionError(
                        "Recursive=True required "
                        "for directory delete"
                    )

                coro = asyncio.to_thread(
                    shutil.rmtree,
                    resolved,
                )

                if timeout:

                    await asyncio.wait_for(
                        coro,
                        timeout=timeout,
                    )

                else:

                    await coro

            else:

                resolved.unlink()

            result = FileOperationResult(
                operation_id=operation_id,

                success=True,

                status=OperationStatus.SUCCESS,

                action="delete",

                path=str(resolved),

                message=(
                    "Delete completed"
                ),

                timestamp=self._timestamp(),

                agent_id=agent_id,
            )

            await self._audit_log(
                result
            )

            return result

        except Exception as e:

            result = FileOperationResult(
                operation_id=operation_id,

                success=False,

                status=OperationStatus.FAILED,

                action="delete",

                path=path,

                message=str(e),

                timestamp=self._timestamp(),

                agent_id=agent_id,
            )

            await self._audit_log(
                result
            )

            return result

    # =====================================================
    # SCAN
    # =====================================================

    async def scan(
        self,
        path: str = ".",
        recursive: bool = True,
        scan_mode: ScanMode = ScanMode.AI_CONTEXT,
        max_files: int = 1000,
        timeout: Optional[int] = None,
        agent_id: Optional[str] = None,
    ) -> ScanResult:

        self._require_initialized()

        resolved = (
            self.paths.resolve_for_scan(
                path
            )
        )

        self._validate_read_access(
            str(resolved),
            agent_id,
        )

        coro = asyncio.to_thread(
            self.scanner.scan_directory,
            str(resolved),
            recursive,
            scan_mode,
            max_files,
        )

        if timeout:

            return await asyncio.wait_for(
                coro,
                timeout=timeout,
            )

        return await coro

    # =====================================================
    # SEARCH
    # =====================================================

    async def search(
        self,
        path: str,
        query: str,
        agent_id: Optional[str] = None,
    ) -> AsyncGenerator[tuple, None]:

        self._require_initialized()

        resolved = (
            self.paths.resolve_for_scan(
                path
            )
        )

        self._validate_read_access(
            str(resolved),
            agent_id,
        )

        results = await asyncio.to_thread(
            lambda: list(
                self.scanner.search_content(
                    str(resolved),
                    query,
                )
            )
        )

        for item in results:
            yield item

    # =====================================================
    # PATH INFO
    # =====================================================

    def get_info(
        self,
        path: str,
    ) -> PathInfo:

        return self.paths.get_path_info(
            path
        )

    # =====================================================
    # AUDIT LOGGER
    # =====================================================

    async def _audit_log(
        self,
        result: FileOperationResult,
    ):

        if not self.enable_audit:
            return

        log_entry = {
            "operation_id":
                result.operation_id,

            "success":
                result.success,

            "status":
                result.status.value,

            "action":
                result.action,

            "path":
                result.path,

            "message":
                result.message,

            "timestamp":
                result.timestamp,

            "agent_id":
                result.agent_id,

            "metadata":
                result.metadata,
        }

        async with asyncio.Lock():

            async with aiofiles.open(
                self.audit_log_path,
                "a",
                encoding="utf-8",
            ) as f:

                await f.write(
                    json.dumps(log_entry)
                    + "\n"
                )

    # =====================================================
    # WRITE SIZE VALIDATION
    # =====================================================

    def _validate_write_size(
        self,
        content: str,
    ):

        size_mb = (
            len(
                content.encode(
                    "utf-8"
                )
            )
            / (1024 * 1024)
        )

        if (
            size_mb
            > self.MAX_WRITE_SIZE_MB
        ):

            raise ValueError(
                f"Write exceeds limit: "
                f"{size_mb:.2f} MB"
            )

    # =====================================================
    # READ PERMISSION
    # =====================================================

    def _validate_read_access(
        self,
        path: str,
        agent_id: Optional[str],
    ):

        if not self.permissions:
            return

        allowed, message = (
            self.permissions.validate_read(
                path=path,
                agent_id=agent_id,
            )
        )

        if not allowed:

            raise PermissionError(
                message
            )

    # =====================================================
    # WRITE PERMISSION
    # =====================================================

    def _validate_write_access(
        self,
        path: str,
        agent_id: Optional[str],
    ):

        if not self.permissions:
            return

        allowed, message = (
            self.permissions.validate_write(
                path=path,
                agent_id=agent_id,
            )
        )

        if not allowed:

            raise PermissionError(
                message
            )

    # =====================================================
    # TIMESTAMP
    # =====================================================

    def _timestamp(
        self,
    ) -> str:

        return datetime.now(
            UTC
        ).isoformat()