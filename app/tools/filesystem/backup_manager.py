"""
AI Agent Backup Manager

Enterprise-grade backup and recovery system
for autonomous AI agent platforms.

Features:
- Async-safe backups
- Atomic index writes
- SHA256 integrity verification
- Compression support
- Collision-safe backup naming
- Deadlock-safe locking architecture
- Restore safety backups
- Streamed verification
- Startup integrity validation
- Retention policies
- Concurrent access protection
- Self-healing backup index
"""

from pathlib import Path

from typing import (
    Optional,
    List,
    Dict,
    Any,
)

from dataclasses import (
    dataclass,
)

from datetime import (
    datetime,
    timedelta,
    UTC,
)

import asyncio
import gzip
import hashlib
import json
import shutil
import tempfile
import uuid
import aiofiles
import os


# =========================================================
# DATA MODEL
# =========================================================

@dataclass
class BackupInfo:

    original_path: str

    backup_path: str

    timestamp: datetime

    checksum: str

    size: int

    compressed: bool

    metadata: Dict[str, Any]


# =========================================================
# BACKUP MANAGER
# =========================================================

class BackupManager:

    def __init__(
        self,
        backup_dir: Optional[str] = None,
        max_backups: int = 10,
        max_backup_size_mb: int = 500,
        compress: bool = True,
        compression_level: int = 4,
    ):

        self.backup_dir = Path(
            backup_dir
            or ".ai_backups"
        ).resolve()

        self.max_backups = (
            max_backups
        )

        self.max_backup_size_mb = (
            max_backup_size_mb
        )

        self.compress = compress

        self.compression_level = (
            compression_level
        )

        self._backup_index: Dict[
            str,
            List[BackupInfo]
        ] = {}

        # =============================================
        # FAST LOOKUP MAP
        # =============================================

        self._path_lookup: Dict[
            str,
            BackupInfo
        ] = {}

        self._index_file = (
            self.backup_dir
            / "backup_index.json"
        )

        self._lock = asyncio.Lock()

    # =====================================================
    # INITIALIZE
    # =====================================================

    async def initialize(self):

        self.backup_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

        await self._load_index()

        await self._validate_index()

    # =====================================================
    # CREATE BACKUP
    # =====================================================

    async def create_backup(
        self,
        file_path: str,
        metadata: Optional[
            Dict[str, Any]
        ] = None,
    ) -> BackupInfo:

        async with self._lock:

            return await self._create_backup_unsafe(
                file_path=file_path,
                metadata=metadata,
            )

    # =====================================================
    # INTERNAL CREATE
    # =====================================================

    async def _create_backup_unsafe(
        self,
        file_path: str,
        metadata: Optional[
            Dict[str, Any]
        ] = None,
    ) -> BackupInfo:

        source = (
            Path(file_path)
            .resolve()
        )

        if not source.exists():

            raise FileNotFoundError(
                f"Cannot backup missing file: "
                f"{file_path}"
            )

        self._validate_backup_size(
            source
        )

        timestamp = datetime.now(
            UTC
        )

        checksum = (
            await self._calculate_checksum(
                source
            )
        )

        # =============================================
        # COLLISION-SAFE NAME
        # =============================================

        unique_id = str(
            uuid.uuid4()
        )[:8]

        backup_name = (
            f"{source.stem}_"
            f"{timestamp.strftime('%Y%m%d_%H%M%S_%f')}_"
            f"{unique_id}"
            f"{source.suffix}"
        )

        if self.compress:

            backup_name += ".gz"

        backup_path = (
            self.backup_dir
            / backup_name
        )

        # =============================================
        # CREATE BACKUP
        # =============================================

        if self.compress:

            await asyncio.to_thread(
                self._compress_backup_sync,
                source,
                backup_path,
            )

        else:

            await asyncio.to_thread(
                shutil.copy2,
                source,
                backup_path,
            )

        info = BackupInfo(
            original_path=str(source),

            backup_path=str(
                backup_path
            ),

            timestamp=timestamp,

            checksum=checksum,

            size=source.stat().st_size,

            compressed=self.compress,

            metadata=metadata or {},
        )

        key = str(source)

        if key not in self._backup_index:

            self._backup_index[
                key
            ] = []

        self._backup_index[
            key
        ].append(info)

        self._path_lookup[
            info.backup_path
        ] = info

        # =============================================
        # CLEANUP
        # =============================================

        await self._cleanup_old_backups_unsafe(
            key
        )

        await self._save_index()

        return info

    # =====================================================
    # RESTORE BACKUP
    # =====================================================

    async def restore_backup(
        self,
        original_path: str,
        backup_timestamp: Optional[
            datetime
        ] = None,
    ) -> bool:

        async with self._lock:

            key = str(
                Path(
                    original_path
                ).resolve()
            )

            backups = (
                self._backup_index.get(
                    key,
                    [],
                )
            )

            if not backups:

                return False

            # =========================================
            # EXACT MATCH
            # =========================================

            if backup_timestamp:

                matching = [

                    b

                    for b in backups

                    if (
                        b.timestamp
                        == backup_timestamp
                    )
                ]

                if not matching:

                    raise ValueError(
                        "Exact backup timestamp "
                        "not found"
                    )

                backup = matching[0]

            else:

                backup = backups[-1]

            backup_path = Path(
                backup.backup_path
            )

            if not backup_path.exists():

                return False

            # =========================================
            # VERIFY INTEGRITY
            # =========================================

            verified = (
                await self._verify_backup_unsafe(
                    backup.backup_path
                )
            )

            if not verified:

                raise ValueError(
                    "Backup integrity failed"
                )

            # =========================================
            # SAFETY BACKUP
            # =========================================

            current_file = Path(
                original_path
            )

            if current_file.exists():

                await self._create_backup_unsafe(
                    original_path,
                    metadata={
                        "restore_safety_backup":
                            True
                    }
                )

            # =========================================
            # RESTORE
            # =========================================

            if backup.compressed:

                await asyncio.to_thread(
                    self._decompress_backup_sync,
                    backup_path,
                    original_path,
                )

            else:

                await asyncio.to_thread(
                    shutil.copy2,
                    backup_path,
                    original_path,
                )

            return True

    # =====================================================
    # VERIFY BACKUP
    # =====================================================

    async def verify_backup(
        self,
        backup_path: str,
    ) -> bool:

        async with self._lock:

            return await self._verify_backup_unsafe(
                backup_path
            )

    # =====================================================
    # INTERNAL VERIFY
    # =====================================================

    async def _verify_backup_unsafe(
        self,
        backup_path: str,
    ) -> bool:

        backup = Path(
            backup_path
        )

        if not backup.exists():

            return False

        found = (
            self._path_lookup.get(
                backup_path
            )
        )

        if not found:

            return False

        # =============================================
        # STREAMED GZIP VERIFICATION
        # =============================================

        if found.compressed:

            checksum = (
                await asyncio.to_thread(
                    self._calculate_compressed_checksum_sync,
                    backup,
                )
            )

        else:

            checksum = (
                await self._calculate_checksum(
                    backup
                )
            )

        return (
            checksum
            == found.checksum
        )

    # =====================================================
    # LIST BACKUPS
    # =====================================================

    async def list_backups(
        self,
        file_path: Optional[
            str
        ] = None,
    ) -> List[BackupInfo]:

        async with self._lock:

            if file_path:

                key = str(
                    Path(
                        file_path
                    ).resolve()
                )

                return list(
                    self._backup_index.get(
                        key,
                        [],
                    )
                )

            all_backups = []

            for backups in (
                self._backup_index.values()
            ):

                all_backups.extend(
                    backups
                )

            return sorted(
                list(all_backups),
                key=lambda b:
                b.timestamp,
                reverse=True,
            )

    # =====================================================
    # DELETE BACKUP
    # =====================================================

    async def delete_backup(
        self,
        backup_path: str,
    ) -> bool:

        async with self._lock:

            return await self._delete_backup_unsafe(
                backup_path
            )

    # =====================================================
    # INTERNAL DELETE
    # =====================================================

    async def _delete_backup_unsafe(
        self,
        backup_path: str,
    ) -> bool:

        path = Path(
            backup_path
        )

        if not path.exists():

            return False

        await asyncio.to_thread(
            path.unlink
        )

        # =============================================
        # REMOVE FROM INDEX
        # =============================================

        for key in list(
            self._backup_index.keys()
        ):

            self._backup_index[
                key
            ] = [

                b

                for b in (
                    self._backup_index[
                        key
                    ]
                )

                if (
                    b.backup_path
                    != backup_path
                )
            ]

        self._path_lookup.pop(
            backup_path,
            None,
        )

        await self._save_index()

        return True

    # =====================================================
    # CLEANUP BY AGE
    # =====================================================

    async def cleanup_old_backups(
        self,
        max_age_days: int = 30,
    ):

        async with self._lock:

            cutoff = (
                datetime.now(UTC)
                - timedelta(
                    days=max_age_days
                )
            )

            for key in list(
                self._backup_index.keys()
            ):

                backups = (
                    self._backup_index[
                        key
                    ]
                )

                to_remove = [

                    b

                    for b in backups

                    if (
                        b.timestamp
                        < cutoff
                    )
                ]

                for backup in to_remove:

                    await self._delete_backup_unsafe(
                        backup.backup_path
                    )

    # =====================================================
    # INTERNAL CLEANUP
    # =====================================================

    async def _cleanup_old_backups_unsafe(
        self,
        key: str,
    ):

        if self.max_backups <= 0:
            return

        backups = (
            self._backup_index.get(
                key,
                [],
            )
        )

        if (
            len(backups)
            <= self.max_backups
        ):

            return

        backups.sort(
            key=lambda b:
            b.timestamp
        )

        to_remove = backups[
            :-self.max_backups
        ]

        keep = backups[
            -self.max_backups:
        ]

        for backup in to_remove:

            backup_file = Path(
                backup.backup_path
            )

            if backup_file.exists():

                await asyncio.to_thread(
                    backup_file.unlink
                )

            self._path_lookup.pop(
                backup.backup_path,
                None,
            )

        self._backup_index[
            key
        ] = keep

    # =====================================================
    # VALIDATE INDEX
    # =====================================================

    async def _validate_index(
        self,
    ):

        changed = False

        for key in list(
            self._backup_index.keys()
        ):

            valid_entries = []

            for backup in (
                self._backup_index[
                    key
                ]
            ):

                if Path(
                    backup.backup_path
                ).exists():

                    valid_entries.append(
                        backup
                    )

                else:

                    changed = True

            self._backup_index[
                key
            ] = valid_entries

        # =============================================
        # REBUILD LOOKUP MAP
        # =============================================

        self._path_lookup.clear()

        for backups in (
            self._backup_index.values()
        ):

            for backup in backups:

                self._path_lookup[
                    backup.backup_path
                ] = backup

        if changed:

            await self._save_index()

    # =====================================================
    # CHECKSUM
    # =====================================================

    async def _calculate_checksum(
        self,
        path: Path,
    ) -> str:

        return await asyncio.to_thread(
            self._calculate_checksum_sync,
            path,
        )

    def _calculate_checksum_sync(
        self,
        path: Path,
    ) -> str:

        sha256 = hashlib.sha256()

        with open(
            path,
            "rb"
        ) as f:

            while True:

                chunk = f.read(
                    65536
                )

                if not chunk:
                    break

                sha256.update(chunk)

        return sha256.hexdigest()

    # =====================================================
    # COMPRESSED CHECKSUM
    # =====================================================

    def _calculate_compressed_checksum_sync(
        self,
        path: Path,
    ) -> str:

        sha256 = hashlib.sha256()

        with gzip.open(
            path,
            "rb"
        ) as f:

            while True:

                chunk = f.read(
                    65536
                )

                if not chunk:
                    break

                sha256.update(chunk)

        return sha256.hexdigest()

    # =====================================================
    # COMPRESS
    # =====================================================

    def _compress_backup_sync(
        self,
        source: Path,
        dest: Path,
    ):

        with open(
            source,
            "rb"
        ) as f_in:

            with gzip.open(
                dest,
                "wb",
                compresslevel=self.compression_level,
            ) as f_out:

                shutil.copyfileobj(
                    f_in,
                    f_out,
                )

    # =====================================================
    # DECOMPRESS
    # =====================================================

    def _decompress_backup_sync(
        self,
        source: Path,
        dest: str,
    ):

        with gzip.open(
            source,
            "rb"
        ) as f_in:

            with open(
                dest,
                "wb"
            ) as f_out:

                shutil.copyfileobj(
                    f_in,
                    f_out,
                )

    # =====================================================
    # LOAD INDEX
    # =====================================================

    async def _load_index(
        self,
    ):

        if not self._index_file.exists():
            return

        async with aiofiles.open(
            self._index_file,
            "r",
            encoding="utf-8",
        ) as f:

            raw = await f.read()

        if not raw.strip():
            return

        data = json.loads(
            raw
        )

        self._backup_index.clear()

        for key, backups in (
            data.items()
        ):

            parsed = []

            for b in backups:

                parsed.append(

                    BackupInfo(
                        original_path=b[
                            "original_path"
                        ],

                        backup_path=b[
                            "backup_path"
                        ],

                        timestamp=(
                            datetime.fromisoformat(
                                b["timestamp"]
                            )
                        ),

                        checksum=b[
                            "checksum"
                        ],

                        size=b[
                            "size"
                        ],

                        compressed=b[
                            "compressed"
                        ],

                        metadata=b.get(
                            "metadata",
                            {},
                        ),
                    )
                )

            self._backup_index[
                key
            ] = parsed

    # =====================================================
    # SAVE INDEX
    # =====================================================

    async def _save_index(
        self,
    ):

        data = {}

        for key, backups in (
            self._backup_index.items()
        ):

            data[key] = [

                {
                    "original_path":
                        b.original_path,

                    "backup_path":
                        b.backup_path,

                    "timestamp":
                        b.timestamp.isoformat(),

                    "checksum":
                        b.checksum,

                    "size":
                        b.size,

                    "compressed":
                        b.compressed,

                    "metadata":
                        b.metadata,
                }

                for b in backups
            ]

        temp_path = (
            self._index_file
            .with_suffix(".tmp")
        )

        async with aiofiles.open(
            temp_path,
            "w",
            encoding="utf-8",
        ) as f:

            await f.write(
                json.dumps(
                    data,
                    indent=2,
                )
            )

        await asyncio.to_thread(
            shutil.move,
            temp_path,
            self._index_file,
        )

    # =====================================================
    # SIZE VALIDATION
    # =====================================================

    def _validate_backup_size(
        self,
        path: Path,
    ):

        size_mb = (
            path.stat().st_size
            / (1024 * 1024)
        )

        if (
            size_mb
            > self.max_backup_size_mb
        ):

            raise ValueError(
                f"Backup exceeds limit: "
                f"{size_mb:.2f} MB"
            )