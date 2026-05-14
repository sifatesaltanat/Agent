"""
Filesystem Tools Package

Enterprise-grade filesystem runtime
for the AI Agent Platform.

IMPORTANT:
All agent-facing filesystem operations
should go through FileManager.

Internal modules may use pathlib safely.

Primary Interface:
    FileManager

Advanced Interfaces:
    PathManager
    BackupManager
    PermissionManager

Features:
- Secure sandboxed filesystem access
- Async-safe file operations
- Transaction-ready editing
- Backup and recovery system
- Permission-aware execution
- AI-safe scanning and reading
- Conflict detection
- Atomic writes
- Audit-ready architecture

Python Requirement:
    Python 3.11+

Dependencies:
    aiofiles
    pyyaml
    chardet

Example:
    from app.tools.filesystem import (
        FileManager
    )

    file_manager = FileManager(
        workspace_root="./workspace"
    )

    await file_manager.initialize()

    # Read file
    result = await file_manager.read(
        "main.py"
    )

    # Write file
    await file_manager.write(
        "main.py",
        generated_code,
    )

    # Edit file
    await file_manager.edit(
        "main.py",
        operations,
    )

    # Scan project
    await file_manager.scan(
        "."
    )
"""

# =========================================================
# DEPENDENCY VALIDATION
# =========================================================

try:

    import aiofiles

except ImportError as e:

    raise ImportError(
        "aiofiles is required.\n"
        "Install with:\n"
        "pip install aiofiles"
    ) from e


# =========================================================
# PRIMARY PUBLIC API
# =========================================================

from .file_manager import (
    FileManager,
)

# =========================================================
# ADVANCED / INFRASTRUCTURE API
# =========================================================

from .path_manager import (
    PathManager,
)

from .backup_manager import (
    BackupManager,
)

from .permissions import (
    PermissionManager,
)

# =========================================================
# INTERNAL SUBSYSTEMS
# =========================================================
# These remain importable directly:
#
# from filesystem.reader import FileReader
#
# But are intentionally excluded from
# __all__ to encourage use of FileManager.
# =========================================================

from .reader import (
    FileReader,
)

from .writer import (
    FileWriter,
)

from .editor import (
    FileEditor,
)

from .scanner import (
    FileScanner,
)

# =========================================================
# PUBLIC EXPORTS
# =========================================================

__all__ = [

    # Primary interface
    "FileManager",

    # Advanced interfaces
    "PathManager",
    "BackupManager",
    "PermissionManager",
]

# =========================================================
# PACKAGE METADATA
# =========================================================

__version__ = "0.1.0"

__author__ = "Sifat"

__license__ = "MIT"

__description__ = (
    "Enterprise-grade filesystem "
    "runtime for autonomous AI agents."
)

PACKAGE_NAME = (
    "AI Agent Filesystem Runtime"
)