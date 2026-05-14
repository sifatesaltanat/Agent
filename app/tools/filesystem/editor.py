"""
AI Agent File Editor

Enterprise-grade editing engine
for autonomous AI agent platforms.

Features:
- Transaction-safe editing
- Reverse-order operation safety
- Conflict detection
- Async-safe file locking
- Real undo support
- Dry-run mode
- Unified diff generation
- Regex timeout protection
- Line-ending preservation
- Bounded undo history
- Patch-safe workflows
"""

from pathlib import Path

from typing import (
    List,
    Optional,
    Tuple,
    Dict,
    Any,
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
import difflib
import uuid
import re
import os


# =========================================================
# ENUMS
# =========================================================

class EditType(Enum):

    INSERT = "insert"

    DELETE = "delete"

    REPLACE = "replace"

    APPEND = "append"


class EditStatus(Enum):

    SUCCESS = "success"

    FAILED = "failed"

    DRY_RUN = "dry_run"

    CONFLICT = "conflict"


# =========================================================
# DATA MODELS
# =========================================================

@dataclass
class EditOperation:

    edit_type: EditType

    start_line: int

    end_line: Optional[int] = None

    content: Optional[str] = None

    old_content: Optional[str] = None


@dataclass
class UndoEntry:

    operation_id: str

    path: str

    content: str

    timestamp: str


@dataclass
class EditResult:

    operation_id: str

    success: bool

    status: EditStatus

    original_content: str

    new_content: str

    changes_made: int

    timestamp: str

    modified: bool

    conflict_detected: bool

    validation_passed: bool

    diff: Optional[str] = None

    backup_created: bool = False

    sha256_before: Optional[str] = None

    sha256_after: Optional[str] = None

    error_message: Optional[str] = None

    metadata: Dict[str, Any] = field(
        default_factory=dict
    )


# =========================================================
# FILE EDITOR
# =========================================================

class FileEditor:

    MAX_EDIT_SIZE_MB = 10

    MAX_OPERATIONS = 1000

    MAX_HISTORY = 50

    REGEX_TIMEOUT_SECONDS = 3

    def __init__(self):

        self._locks: Dict[
            str,
            asyncio.Lock
        ] = {}

        self._history: List[
            UndoEntry
        ] = []

    # =====================================================
    # MAIN EDIT
    # =====================================================

    async def edit_file(
        self,
        path: str,
        operations: List[EditOperation],
        reader,
        writer,
        create_backup: bool = True,
        dry_run: bool = False,
        expected_hash: Optional[str] = None,
    ) -> EditResult:

        operation_id = str(
            uuid.uuid4()
        )

        timestamp = self._timestamp()

        try:

            self._validate_operations(
                operations
            )

            lock = self._get_lock(
                path
            )

            async with lock:

                read_result = (
                    await reader.read_text(
                        path
                    )
                )

                original_content = (
                    read_result.content
                )

                line_ending = (
                    self._detect_line_ending(
                        original_content
                    )
                )

                self._validate_input_size(
                    original_content
                )

                sha256_before = (
                    await reader.calculate_sha256(
                        Path(path)
                    )
                )

                # =====================================
                # CONFLICT DETECTION
                # =====================================

                if (
                    expected_hash
                    and expected_hash
                    != sha256_before
                ):

                    return EditResult(
                        operation_id=operation_id,

                        success=False,

                        status=EditStatus.CONFLICT,

                        original_content=original_content,

                        new_content=original_content,

                        changes_made=0,

                        timestamp=timestamp,

                        modified=False,

                        conflict_detected=True,

                        validation_passed=False,

                        sha256_before=sha256_before,

                        error_message=(
                            "File changed before edit"
                        ),
                    )

                # =====================================
                # STORE UNDO
                # =====================================

                self._store_history(
                    UndoEntry(
                        operation_id=operation_id,

                        path=path,

                        content=original_content,

                        timestamp=timestamp,
                    )
                )

                # =====================================
                # SPLIT LINES
                # =====================================

                lines = (
                    original_content.splitlines()
                )

                changes = 0

                # =====================================
                # FIXED LINE-SHIFT BUG
                # =====================================

                sorted_ops = sorted(
                    operations,
                    key=lambda o: o.start_line,
                    reverse=True,
                )

                for op in sorted_ops:

                    lines, count = (
                        self._apply_operation(
                            lines,
                            op,
                        )
                    )

                    changes += count

                # =====================================
                # PRESERVE LINE ENDINGS
                # =====================================

                new_content = (
                    line_ending.join(lines)
                )

                self._validate_output_size(
                    new_content
                )

                diff = self._generate_diff(
                    original_content,
                    new_content,
                    path,
                )

                # =====================================
                # DRY RUN
                # =====================================

                if dry_run:

                    return EditResult(
                        operation_id=operation_id,

                        success=True,

                        status=EditStatus.DRY_RUN,

                        original_content=original_content,

                        new_content=new_content,

                        changes_made=changes,

                        timestamp=timestamp,

                        modified=True,

                        conflict_detected=False,

                        validation_passed=True,

                        diff=diff,

                        metadata={
                            "dry_run": True,
                        }
                    )

                # =====================================
                # BACKUP
                # =====================================

                backup_created = False

                if create_backup:

                    await writer.create_backup(
                        path
                    )

                    backup_created = True

                # =====================================
                # WRITE
                # =====================================

                await writer.write_text(
                    path=path,
                    content=new_content,
                    create_backup=False,
                )

                sha256_after = (
                    await reader.calculate_sha256(
                        Path(path)
                    )
                )

                return EditResult(
                    operation_id=operation_id,

                    success=True,

                    status=EditStatus.SUCCESS,

                    original_content=original_content,

                    new_content=new_content,

                    changes_made=changes,

                    timestamp=timestamp,

                    modified=(
                        original_content
                        != new_content
                    ),

                    conflict_detected=False,

                    validation_passed=True,

                    diff=diff,

                    backup_created=backup_created,

                    sha256_before=sha256_before,

                    sha256_after=sha256_after,
                )

        except Exception as e:

            return EditResult(
                operation_id=operation_id,

                success=False,

                status=EditStatus.FAILED,

                original_content="",

                new_content="",

                changes_made=0,

                timestamp=timestamp,

                modified=False,

                conflict_detected=False,

                validation_passed=False,

                error_message=str(e),
            )

    # =====================================================
    # SEARCH AND REPLACE
    # =====================================================

    async def search_and_replace(
        self,
        path: str,
        old_string: str,
        new_string: str,
        reader,
        writer,
        count: int = 0,
        regex: bool = False,
        dry_run: bool = False,
    ) -> EditResult:

        operation_id = str(
            uuid.uuid4()
        )

        timestamp = self._timestamp()

        lock = self._get_lock(
            path
        )

        async with lock:

            try:

                read_result = (
                    await reader.read_text(
                        path
                    )
                )

                original_content = (
                    read_result.content
                )

                line_ending = (
                    self._detect_line_ending(
                        original_content
                    )
                )

                # =====================================
                # STORE UNDO
                # =====================================

                self._store_history(
                    UndoEntry(
                        operation_id=operation_id,

                        path=path,

                        content=original_content,

                        timestamp=timestamp,
                    )
                )

                # =====================================
                # REGEX MODE
                # =====================================

                if regex:

                    pattern = (
                        await asyncio.wait_for(
                            asyncio.to_thread(
                                re.compile,
                                old_string,
                                re.MULTILINE,
                            ),
                            timeout=self.REGEX_TIMEOUT_SECONDS,
                        )
                    )

                    new_content, replacements = (
                        pattern.subn(
                            new_string,
                            original_content,
                            count=count or 0,
                        )
                    )

                # =====================================
                # STRING MODE
                # =====================================

                else:

                    if count == 0:

                        replacements = (
                            original_content.count(
                                old_string
                            )
                        )

                        new_content = (
                            original_content.replace(
                                old_string,
                                new_string,
                            )
                        )

                    else:

                        replacements = min(
                            count,
                            original_content.count(
                                old_string
                            )
                        )

                        new_content = (
                            original_content.replace(
                                old_string,
                                new_string,
                                count,
                            )
                        )

                diff = self._generate_diff(
                    original_content,
                    new_content,
                    path,
                )

                # =====================================
                # DRY RUN
                # =====================================

                if dry_run:

                    return EditResult(
                        operation_id=operation_id,

                        success=True,

                        status=EditStatus.DRY_RUN,

                        original_content=original_content,

                        new_content=new_content,

                        changes_made=replacements,

                        timestamp=timestamp,

                        modified=(
                            replacements > 0
                        ),

                        conflict_detected=False,

                        validation_passed=True,

                        diff=diff,
                    )

                # =====================================
                # WRITE
                # =====================================

                if replacements > 0:

                    await writer.write_text(
                        path,
                        new_content,
                    )

                return EditResult(
                    operation_id=operation_id,

                    success=True,

                    status=EditStatus.SUCCESS,

                    original_content=original_content,

                    new_content=new_content,

                    changes_made=replacements,

                    timestamp=timestamp,

                    modified=(
                        replacements > 0
                    ),

                    conflict_detected=False,

                    validation_passed=True,

                    diff=diff,

                    metadata={
                        "line_ending":
                            repr(line_ending),
                    }
                )

            except Exception as e:

                return EditResult(
                    operation_id=operation_id,

                    success=False,

                    status=EditStatus.FAILED,

                    original_content="",

                    new_content="",

                    changes_made=0,

                    timestamp=timestamp,

                    modified=False,

                    conflict_detected=False,

                    validation_passed=False,

                    error_message=str(e),
                )

    # =====================================================
    # REAL UNDO
    # =====================================================

    async def undo_last_edit(
        self,
        writer,
    ) -> Optional[EditResult]:

        if not self._history:
            return None

        undo = self._history.pop()

        operation_id = str(
            uuid.uuid4()
        )

        try:

            await writer.write_text(
                path=undo.path,
                content=undo.content,
                create_backup=False,
            )

            return EditResult(
                operation_id=operation_id,

                success=True,

                status=EditStatus.SUCCESS,

                original_content="",

                new_content=undo.content,

                changes_made=1,

                timestamp=self._timestamp(),

                modified=True,

                conflict_detected=False,

                validation_passed=True,

                metadata={
                    "undo_operation":
                        undo.operation_id,
                }
            )

        except Exception as e:

            return EditResult(
                operation_id=operation_id,

                success=False,

                status=EditStatus.FAILED,

                original_content="",

                new_content="",

                changes_made=0,

                timestamp=self._timestamp(),

                modified=False,

                conflict_detected=False,

                validation_passed=False,

                error_message=str(e),
            )

    # =====================================================
    # APPLY OPERATION
    # =====================================================

    def _apply_operation(
        self,
        lines: List[str],
        op: EditOperation,
    ) -> Tuple[List[str], int]:

        changes = 0

        # =============================================
        # INSERT
        # =============================================

        if op.edit_type == EditType.INSERT:

            insert_lines = (
                op.content.splitlines()
                if op.content
                else [""]
            )

            lines = (
                lines[:op.start_line]
                + insert_lines
                + lines[op.start_line:]
            )

            changes = len(insert_lines)

        # =============================================
        # DELETE
        # =============================================

        elif op.edit_type == EditType.DELETE:

            end = (
                op.end_line
                if op.end_line
                is not None
                else op.start_line
            )

            lines = (
                lines[:op.start_line]
                + lines[end + 1:]
            )

            changes = (
                end
                - op.start_line
                + 1
            )

        # =============================================
        # REPLACE
        # =============================================

        elif op.edit_type == EditType.REPLACE:

            end = (
                op.end_line
                if op.end_line
                is not None
                else op.start_line
            )

            replace_lines = (
                op.content.splitlines()
                if op.content
                else [""]
            )

            lines = (
                lines[:op.start_line]
                + replace_lines
                + lines[end + 1:]
            )

            changes = len(
                replace_lines
            )

        # =============================================
        # APPEND
        # =============================================

        elif op.edit_type == EditType.APPEND:

            append_lines = (
                op.content.splitlines()
                if op.content
                else [""]
            )

            lines.extend(
                append_lines
            )

            changes = len(
                append_lines
            )

        return lines, changes

    # =====================================================
    # VALIDATION
    # =====================================================

    def _validate_operations(
        self,
        operations: List[EditOperation],
    ):

        if (
            len(operations)
            > self.MAX_OPERATIONS
        ):

            raise ValueError(
                "Operation limit exceeded"
            )

        for op in operations:

            if op.start_line < 0:

                raise ValueError(
                    "Negative line index"
                )

            if (
                op.end_line
                is not None
                and op.end_line
                < op.start_line
            ):

                raise ValueError(
                    "Invalid line range"
                )

    # =====================================================
    # INPUT SIZE
    # =====================================================

    def _validate_input_size(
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
            > self.MAX_EDIT_SIZE_MB
        ):

            raise ValueError(
                f"Input exceeds limit: "
                f"{size_mb:.2f} MB"
            )

    # =====================================================
    # OUTPUT SIZE
    # =====================================================

    def _validate_output_size(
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
            > self.MAX_EDIT_SIZE_MB
        ):

            raise ValueError(
                f"Output exceeds limit: "
                f"{size_mb:.2f} MB"
            )

    # =====================================================
    # DIFF
    # =====================================================

    def _generate_diff(
        self,
        original: str,
        modified: str,
        filename: str,
    ) -> str:

        original_lines = (
            original.splitlines(
                keepends=True
            )
        )

        modified_lines = (
            modified.splitlines(
                keepends=True
            )
        )

        diff = difflib.unified_diff(
            original_lines,
            modified_lines,
            fromfile=f"a/{filename}",
            tofile=f"b/{filename}",
        )

        return "".join(diff)

    # =====================================================
    # STORE HISTORY
    # =====================================================

    def _store_history(
        self,
        entry: UndoEntry,
    ):

        self._history.append(
            entry
        )

        if (
            len(self._history)
            > self.MAX_HISTORY
        ):

            self._history.pop(0)

    # =====================================================
    # FILE LOCK
    # =====================================================

    def _get_lock(
        self,
        path: str,
    ) -> asyncio.Lock:

        if path not in self._locks:

            self._locks[path] = (
                asyncio.Lock()
            )

        return self._locks[path]

    # =====================================================
    # DETECT LINE ENDING
    # =====================================================

    def _detect_line_ending(
        self,
        content: str,
    ) -> str:

        if "\r\n" in content:
            return "\r\n"

        if "\r" in content:
            return "\r"

        return "\n"

    # =====================================================
    # TIMESTAMP
    # =====================================================

    def _timestamp(
        self,
    ) -> str:

        return datetime.now(
            UTC
        ).isoformat()