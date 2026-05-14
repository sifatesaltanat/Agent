"""
Permissions Module

File and directory permission management for the AI Agent Platform.
Handles access control and security policies.
"""

import os
import stat
from pathlib import Path
from typing import Optional, Tuple, List
from dataclasses import dataclass
from enum import Enum

# Unix-only modules (not available on Windows)
try:
    import pwd
    import grp
    _HAS_UNIX_MODULES = True
except ImportError:
    pwd = None
    grp = None
    _HAS_UNIX_MODULES = False


class PermissionLevel(Enum):
    """Standard permission levels."""
    NONE = 0
    READ = 4
    WRITE = 2
    EXECUTE = 1
    READ_WRITE = 6
    FULL = 7


@dataclass
class FilePermissions:
    """Detailed file permission information."""
    owner_read: bool
    owner_write: bool
    owner_execute: bool
    group_read: bool
    group_write: bool
    group_execute: bool
    other_read: bool
    other_write: bool
    other_execute: bool
    owner: str
    group: str
    mode: int


class PermissionManager:
    """Manages file system permissions and access control."""
    
    def __init__(self):
        self._restricted_paths: set = set()
        self._read_only_paths: set = set()
    
    def get_permissions(self, path: str) -> FilePermissions:
        """Get detailed permissions for file or directory."""
        file_path = Path(path)
        
        if not file_path.exists():
            raise FileNotFoundError(f"Path does not exist: {path}")
        
        mode = file_path.stat().st_mode
        
        # Get owner and group names (Unix-like systems)
        try:
            if _HAS_UNIX_MODULES and pwd:
                owner = pwd.getpwuid(file_path.stat().st_uid).pw_name
            else:
                owner = str(file_path.stat().st_uid)
        except (KeyError, AttributeError):
            owner = str(file_path.stat().st_uid)
        
        try:
            if _HAS_UNIX_MODULES and grp:
                group = grp.getgrgid(file_path.stat().st_gid).gr_name
            else:
                group = str(file_path.stat().st_gid)
        except (KeyError, AttributeError):
            group = str(file_path.stat().st_gid)
        
        return FilePermissions(
            owner_read=bool(mode & stat.S_IRUSR),
            owner_write=bool(mode & stat.S_IWUSR),
            owner_execute=bool(mode & stat.S_IXUSR),
            group_read=bool(mode & stat.S_IRGRP),
            group_write=bool(mode & stat.S_IWGRP),
            group_execute=bool(mode & stat.S_IXGRP),
            other_read=bool(mode & stat.S_IROTH),
            other_write=bool(mode & stat.S_IWOTH),
            other_execute=bool(mode & stat.S_IXOTH),
            owner=owner,
            group=group,
            mode=stat.S_IMODE(mode)
        )
    
    def set_permissions(
        self,
        path: str,
        mode: int,
        recursive: bool = False
    ) -> bool:
        """Set file permissions (octal mode)."""
        file_path = Path(path)
        
        if not file_path.exists():
            return False
        
        try:
            if recursive and file_path.is_dir():
                for root, dirs, files in os.walk(path):
                    for d in dirs:
                        os.chmod(os.path.join(root, d), mode)
                    for f in files:
                        os.chmod(os.path.join(root, f), mode)
            
            os.chmod(path, mode)
            return True
            
        except OSError:
            return False
    
    def check_access(
        self,
        path: str,
        read: bool = False,
        write: bool = False,
        execute: bool = False
    ) -> bool:
        """Check if current user has specified access."""
        file_path = Path(path)
        
        if not file_path.exists():
            return False
        
        checks = []
        if read:
            checks.append(os.R_OK)
        if write:
            checks.append(os.W_OK)
        if execute:
            checks.append(os.X_OK)
        
        return all(os.access(path, check) for check in checks)
    
    def make_read_only(self, path: str, recursive: bool = False) -> bool:
        """Make file or directory read-only."""
        return self.set_permissions(path, 0o444, recursive)
    
    def make_writable(self, path: str, recursive: bool = False) -> bool:
        """Make file or directory writable by owner."""
        return self.set_permissions(path, 0o644, recursive)
    
    def make_executable(self, path: str, recursive: bool = False) -> bool:
        """Make file executable."""
        return self.set_permissions(path, 0o755, recursive)
    
    def add_restricted_path(self, path: str):
        """Add path to restricted list (no access)."""
        self._restricted_paths.add(Path(path).resolve())
    
    def add_read_only_path(self, path: str):
        """Add path to read-only list."""
        self._read_only_paths.add(Path(path).resolve())
    
    def is_restricted(self, path: str) -> bool:
        """Check if path is in restricted list."""
        resolved = Path(path).resolve()
        
        for restricted in self._restricted_paths:
            try:
                resolved.relative_to(restricted)
                return True
            except ValueError:
                continue
        
        return False
    
    def is_read_only(self, path: str) -> bool:
        """Check if path is in read-only list."""
        resolved = Path(path).resolve()
        
        for read_only in self._read_only_paths:
            try:
                resolved.relative_to(read_only)
                return True
            except ValueError:
                continue
        
        return False
    
    def validate_write_operation(self, path: str) -> Tuple[bool, str]:
        """Validate if write operation is allowed."""
        if self.is_restricted(path):
            return False, f"Path is restricted: {path}"
        
        if self.is_read_only(path):
            return False, f"Path is read-only: {path}"
        
        if not self.check_access(path, write=True):
            return False, f"No write permission: {path}"
        
        return True, "OK"
    
    def get_file_mode_string(self, path: str) -> str:
        """Get Unix-style mode string (e.g., 'drwxr-xr-x')."""
        file_path = Path(path)
        
        if not file_path.exists():
            return "??????????"
        
        perms = self.get_permissions(path)
        
        mode_str = "d" if file_path.is_dir() else "-"
        mode_str += "r" if perms.owner_read else "-"
        mode_str += "w" if perms.owner_write else "-"
        mode_str += "x" if perms.owner_execute else "-"
        mode_str += "r" if perms.group_read else "-"
        mode_str += "w" if perms.group_write else "-"
        mode_str += "x" if perms.group_execute else "-"
        mode_str += "r" if perms.other_read else "-"
        mode_str += "w" if perms.other_write else "-"
        mode_str += "x" if perms.other_execute else "-"
        
        return mode_str
    
    def normalize_permissions(self, path: str) -> bool:
        """Set standard permissions based on file type."""
        file_path = Path(path)
        
        if not file_path.exists():
            return False
        
        if file_path.is_dir():
            # Directories: rwxr-xr-x (755)
            return self.set_permissions(path, 0o755)
        else:
            # Files: rw-r--r-- (644)
            return self.set_permissions(path, 0o644)
    
    def secure_delete(self, path: str) -> bool:
        """Securely delete file by overwriting before removal."""
        file_path = Path(path)
        
        if not file_path.is_file():
            return False
        
        try:
            size = file_path.stat().st_size
            
            # Overwrite with zeros
            with open(path, 'wb') as f:
                f.write(b'\x00' * size)
            
            # Overwrite with ones
            with open(path, 'wb') as f:
                f.write(b'\xff' * size)
            
            # Overwrite with random
            import secrets
            with open(path, 'wb') as f:
                f.write(secrets.token_bytes(size))
            
            # Delete
            file_path.unlink()
            return True
            
        except OSError:
            return False
