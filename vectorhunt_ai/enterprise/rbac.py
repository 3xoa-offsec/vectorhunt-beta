"""
Role-Based Access Control (RBAC) for VectorHunt AI.
Provides enterprise-grade user management and access control.
"""

import uuid
from typing import Dict, List, Set, Optional, Any
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime, timedelta

from ..utils.logging import get_logger
from ..database import database_manager

logger = get_logger("rbac")


class Permission(Enum):
    """System permissions"""
    # Scanning permissions
    SCAN_READ = "scan:read"
    SCAN_WRITE = "scan:write"
    SCAN_DELETE = "scan:delete"
    SCAN_EXECUTE = "scan:execute"
    
    # Vulnerability permissions
    VULN_READ = "vuln:read"
    VULN_WRITE = "vuln:write"
    VULN_DELETE = "vuln:delete"
    VULN_EXPLOIT = "vuln:exploit"
    
    # Report permissions
    REPORT_READ = "report:read"
    REPORT_WRITE = "report:write"
    REPORT_DELETE = "report:delete"
    REPORT_EXPORT = "report:export"
    
    # User management permissions
    USER_READ = "user:read"
    USER_WRITE = "user:write"
    USER_DELETE = "user:delete"
    USER_ADMIN = "user:admin"
    
    # System permissions
    SYSTEM_CONFIG = "system:config"
    SYSTEM_ADMIN = "system:admin"
    SYSTEM_AUDIT = "system:audit"
    
    # Agent permissions
    AGENT_READ = "agent:read"
    AGENT_WRITE = "agent:write"
    AGENT_CONTROL = "agent:control"
    
    # Knowledge base permissions
    KB_READ = "kb:read"
    KB_WRITE = "kb:write"
    KB_ADMIN = "kb:admin"


@dataclass
class Role:
    """User role with permissions"""
    id: str
    name: str
    description: str
    permissions: Set[Permission] = field(default_factory=set)
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now().isoformat())
    
    def has_permission(self, permission: Permission) -> bool:
        """Check if role has specific permission"""
        return permission in self.permissions
    
    def add_permission(self, permission: Permission):
        """Add permission to role"""
        self.permissions.add(permission)
        self.updated_at = datetime.now().isoformat()
    
    def remove_permission(self, permission: Permission):
        """Remove permission from role"""
        self.permissions.discard(permission)
        self.updated_at = datetime.now().isoformat()


@dataclass
class User:
    """System user"""
    id: str
    username: str
    email: str
    password_hash: str
    roles: Set[str] = field(default_factory=set)  # Role IDs
    active: bool = True
    last_login: Optional[str] = None
    failed_login_attempts: int = 0
    locked_until: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now().isoformat())
    
    def is_locked(self) -> bool:
        """Check if user account is locked"""
        if not self.locked_until:
            return False
        
        return datetime.fromisoformat(self.locked_until) > datetime.now()
    
    def lock_account(self, duration_minutes: int = 30):
        """Lock user account for specified duration"""
        self.locked_until = (datetime.now() + timedelta(minutes=duration_minutes)).isoformat()
        self.updated_at = datetime.now().isoformat()
    
    def unlock_account(self):
        """Unlock user account"""
        self.locked_until = None
        self.failed_login_attempts = 0
        self.updated_at = datetime.now().isoformat()


class RBACManager:
    """Role-Based Access Control Manager"""
    
    def __init__(self):
        self.roles: Dict[str, Role] = {}
        self.users: Dict[str, User] = {}
        self.sessions: Dict[str, Dict[str, Any]] = {}
        self.logger = get_logger("rbac_manager")
        
        # Initialize default roles
        self._initialize_default_roles()
    
    def _initialize_default_roles(self):
        """Initialize default system roles"""
        # Security Analyst Role
        analyst_role = Role(
            id="analyst",
            name="Security Analyst",
            description="Can perform scans and view vulnerabilities",
            permissions={
                Permission.SCAN_READ,
                Permission.SCAN_WRITE,
                Permission.SCAN_EXECUTE,
                Permission.VULN_READ,
                Permission.REPORT_READ,
                Permission.REPORT_WRITE,
                Permission.AGENT_READ,
                Permission.KB_READ
            }
        )
        self.roles[analyst_role.id] = analyst_role
        
        # Penetration Tester Role
        pentester_role = Role(
            id="pentester",
            name="Penetration Tester",
            description="Can perform scans and exploit vulnerabilities",
            permissions={
                Permission.SCAN_READ,
                Permission.SCAN_WRITE,
                Permission.SCAN_EXECUTE,
                Permission.VULN_READ,
                Permission.VULN_WRITE,
                Permission.VULN_EXPLOIT,
                Permission.REPORT_READ,
                Permission.REPORT_WRITE,
                Permission.REPORT_EXPORT,
                Permission.AGENT_READ,
                Permission.AGENT_WRITE,
                Permission.KB_READ,
                Permission.KB_WRITE
            }
        )
        self.roles[pentester_role.id] = pentester_role
        
        # Security Manager Role
        manager_role = Role(
            id="manager",
            name="Security Manager",
            description="Can manage teams and view reports",
            permissions={
                Permission.SCAN_READ,
                Permission.VULN_READ,
                Permission.REPORT_READ,
                Permission.REPORT_EXPORT,
                Permission.USER_READ,
                Permission.AGENT_READ,
                Permission.KB_READ,
                Permission.SYSTEM_AUDIT
            }
        )
        self.roles[manager_role.id] = manager_role
        
        # System Administrator Role
        admin_role = Role(
            id="admin",
            name="System Administrator",
            description="Full system access and administration",
            permissions=set(Permission)  # All permissions
        )
        self.roles[admin_role.id] = admin_role
        
        # Auditor Role
        auditor_role = Role(
            id="auditor",
            name="Security Auditor",
            description="Read-only access for compliance auditing",
            permissions={
                Permission.SCAN_READ,
                Permission.VULN_READ,
                Permission.REPORT_READ,
                Permission.USER_READ,
                Permission.SYSTEM_AUDIT,
                Permission.KB_READ
            }
        )
        self.roles[auditor_role.id] = auditor_role
        
        self.logger.info("Default RBAC roles initialized")
    
    def create_user(self, username: str, email: str, password: str, 
                   role_ids: List[str] = None) -> str:
        """Create a new user"""
        try:
            from ..utils.encryption import encryption_manager
            
            user_id = str(uuid.uuid4())
            password_hash = encryption_manager.hash_password(password)
            
            user = User(
                id=user_id,
                username=username,
                email=email,
                password_hash=password_hash["hash"],
                roles=set(role_ids or ["analyst"])
            )
            
            self.users[user_id] = user
            
            self.logger.info(f"User created: {username} ({user_id})")
            return user_id
            
        except Exception as e:
            self.logger.error(f"Failed to create user: {e}")
            raise
    
    def authenticate_user(self, username: str, password: str) -> Optional[str]:
        """Authenticate user and return session token"""
        try:
            from ..utils.encryption import encryption_manager
            
            # Find user by username
            user = None
            for u in self.users.values():
                if u.username == username:
                    user = u
                    break
            
            if not user:
                self.logger.warning(f"Authentication failed: user not found - {username}")
                return None
            
            # Check if account is locked
            if user.is_locked():
                self.logger.warning(f"Authentication failed: account locked - {username}")
                return None
            
            # Check if account is active
            if not user.active:
                self.logger.warning(f"Authentication failed: account inactive - {username}")
                return None
            
            # Verify password
            if not encryption_manager.verify_password(password, user.password_hash):
                user.failed_login_attempts += 1
                
                # Lock account after 5 failed attempts
                if user.failed_login_attempts >= 5:
                    user.lock_account(30)  # Lock for 30 minutes
                    self.logger.warning(f"Account locked due to failed attempts: {username}")
                
                self.logger.warning(f"Authentication failed: invalid password - {username}")
                return None
            
            # Reset failed attempts on successful login
            user.failed_login_attempts = 0
            user.last_login = datetime.now().isoformat()
            
            # Create session
            session_token = encryption_manager.generate_api_key("session", 32)
            self.sessions[session_token] = {
                "user_id": user.id,
                "username": username,
                "created_at": datetime.now().isoformat(),
                "expires_at": (datetime.now() + timedelta(hours=8)).isoformat(),
                "permissions": self.get_user_permissions(user.id)
            }
            
            self.logger.info(f"User authenticated successfully: {username}")
            return session_token
            
        except Exception as e:
            self.logger.error(f"Authentication error: {e}")
            return None
    
    def validate_session(self, session_token: str) -> Optional[Dict[str, Any]]:
        """Validate session token"""
        try:
            session = self.sessions.get(session_token)
            if not session:
                return None
            
            # Check expiration
            expires_at = datetime.fromisoformat(session["expires_at"])
            if expires_at < datetime.now():
                del self.sessions[session_token]
                return None
            
            return session
            
        except Exception as e:
            self.logger.error(f"Session validation error: {e}")
            return None
    
    def check_permission(self, session_token: str, permission: Permission) -> bool:
        """Check if user has specific permission"""
        session = self.validate_session(session_token)
        if not session:
            return False
        
        user_permissions = session.get("permissions", set())
        return permission in user_permissions
    
    def get_user_permissions(self, user_id: str) -> Set[Permission]:
        """Get all permissions for a user"""
        user = self.users.get(user_id)
        if not user:
            return set()
        
        permissions = set()
        for role_id in user.roles:
            role = self.roles.get(role_id)
            if role:
                permissions.update(role.permissions)
        
        return permissions
    
    def create_role(self, name: str, description: str, 
                   permissions: List[Permission] = None) -> str:
        """Create a new role"""
        try:
            role_id = str(uuid.uuid4())
            role = Role(
                id=role_id,
                name=name,
                description=description,
                permissions=set(permissions or [])
            )
            
            self.roles[role_id] = role
            
            self.logger.info(f"Role created: {name} ({role_id})")
            return role_id
            
        except Exception as e:
            self.logger.error(f"Failed to create role: {e}")
            raise
    
    def assign_role_to_user(self, user_id: str, role_id: str) -> bool:
        """Assign role to user"""
        try:
            user = self.users.get(user_id)
            role = self.roles.get(role_id)
            
            if not user or not role:
                return False
            
            user.roles.add(role_id)
            user.updated_at = datetime.now().isoformat()
            
            self.logger.info(f"Role {role.name} assigned to user {user.username}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to assign role: {e}")
            return False
    
    def revoke_role_from_user(self, user_id: str, role_id: str) -> bool:
        """Revoke role from user"""
        try:
            user = self.users.get(user_id)
            
            if not user:
                return False
            
            user.roles.discard(role_id)
            user.updated_at = datetime.now().isoformat()
            
            self.logger.info(f"Role revoked from user {user.username}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to revoke role: {e}")
            return False
    
    def get_user_info(self, user_id: str) -> Optional[Dict[str, Any]]:
        """Get user information"""
        user = self.users.get(user_id)
        if not user:
            return None
        
        return {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "roles": [
                {
                    "id": role_id,
                    "name": self.roles[role_id].name,
                    "description": self.roles[role_id].description
                }
                for role_id in user.roles if role_id in self.roles
            ],
            "active": user.active,
            "last_login": user.last_login,
            "created_at": user.created_at
        }
    
    def list_users(self) -> List[Dict[str, Any]]:
        """List all users"""
        return [self.get_user_info(user_id) for user_id in self.users.keys()]
    
    def list_roles(self) -> List[Dict[str, Any]]:
        """List all roles"""
        return [
            {
                "id": role.id,
                "name": role.name,
                "description": role.description,
                "permissions": [p.value for p in role.permissions],
                "created_at": role.created_at
            }
            for role in self.roles.values()
        ]
    
    def deactivate_user(self, user_id: str) -> bool:
        """Deactivate user account"""
        try:
            user = self.users.get(user_id)
            if user:
                user.active = False
                user.updated_at = datetime.now().isoformat()
                
                # Invalidate all sessions for this user
                sessions_to_remove = []
                for token, session in self.sessions.items():
                    if session["user_id"] == user_id:
                        sessions_to_remove.append(token)
                
                for token in sessions_to_remove:
                    del self.sessions[token]
                
                self.logger.info(f"User deactivated: {user.username}")
                return True
            
            return False
            
        except Exception as e:
            self.logger.error(f"Failed to deactivate user: {e}")
            return False
    
    def logout_user(self, session_token: str) -> bool:
        """Logout user by invalidating session"""
        try:
            if session_token in self.sessions:
                session = self.sessions[session_token]
                username = session.get("username", "unknown")
                del self.sessions[session_token]
                
                self.logger.info(f"User logged out: {username}")
                return True
            
            return False
            
        except Exception as e:
            self.logger.error(f"Logout error: {e}")
            return False


# Global RBAC manager
rbac_manager = RBACManager()