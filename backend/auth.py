import logging
import datetime
import hashlib
import hmac
import os
import secrets
from typing import Optional, Dict, Any

from flask import current_app, session
from werkzeug.security import generate_password_hash, check_password_hash

from backend.utils import cache_get, cache_set, cache_delete

logger = logging.getLogger(__name__)


class AuthService:
    """
    AuthService provides user authentication and profile management functionalities.
    It handles user registration, login, logout, session management, token generation,
    and profile updates with security best practices.
    """

    _instance = None

    @staticmethod
    def get_instance():
        if AuthService._instance is None:
            AuthService._instance = AuthService()
        return AuthService._instance

    def __init__(self):
        # Singleton enforcement
        if AuthService._instance is not None:
            raise Exception("This class is a singleton!")
        self._user_store = {}  # Simulated user DB: username -> user dict
        self._session_store = {}  # session_token -> username
        self._token_expiry_seconds = current_app.config.get("TOKEN_EXPIRY_SECONDS", 3600)
        self._max_failed_attempts = current_app.config.get("MAX_FAILED_LOGIN_ATTEMPTS", 5)
        self._account_lock_duration = current_app.config.get("ACCOUNT_LOCK_DURATION_SECONDS", 900)
        self._failed_login_cache_prefix = "failed_login_"
        self._account_lock_cache_prefix = "account_lock_"

    def _hash_password(self, password: str) -> str:
        return generate_password_hash(password)

    def _verify_password(self, password: str, password_hash: str) -> bool:
        return check_password_hash(password_hash, password)

    def _generate_token(self) -> str:
        return secrets.token_urlsafe(32)

    def _get_failed_attempts_cache_key(self, username: str) -> str:
        return f"{self._failed_login_cache_prefix}{username}"

    def _get_account_lock_cache_key(self, username: str) -> str:
        return f"{self._account_lock_cache_prefix}{username}"

    def register_user(self, username: str, password: str, email: str, full_name: Optional[str] = None) -> Dict[str, Any]:
        """
        Registers a new user with hashed password and initial profile data.
        Raises ValueError if username already exists or input invalid.
        """
        username = username.strip().lower()
        email = email.strip().lower()

        if not username or not password or not email:
            logger.debug("Registration failed due to missing fields.")
            raise ValueError("Username, password, and email are required.")

        if username in self._user_store:
            logger.debug(f"Registration failed: username '{username}' already exists.")
            raise ValueError("Username already exists.")

        password_hash = self._hash_password(password)
        user_profile = {
            "username": username,
            "password_hash": password_hash,
            "email": email,
            "full_name": full_name or "",
            "created_at": datetime.datetime.utcnow(),
            "last_login": None,
            "profile_updated_at": None,
            "is_active": True,
            "is_locked": False,
            "roles": ["user"],
        }
        self._user_store[username] = user_profile
        logger.info(f"User registered: {username}")
        return self._sanitize_user_profile(user_profile)

    def login(self, username: str, password: str) -> str:
        """
        Authenticates user credentials and returns a session token.
        Raises ValueError on failure or locked account.
        """
        username = username.strip().lower()
        user = self._user_store.get(username)
        if user is None:
            logger.warning(f"Login failed: username '{username}' not found.")
            raise ValueError("Invalid username or password.")

        if not user.get("is_active", True):
            logger.warning(f"Login attempt for inactive user '{username}'.")
            raise ValueError("Account is inactive.")

        # Check if account is locked due to failed attempts
        if self._is_account_locked(username):
            logger.warning(f"Login attempt for locked account '{username}'.")
            raise ValueError("Account is temporarily locked due to multiple failed login attempts. Please try again later.")

        if not self._verify_password(password, user["password_hash"]):
            self._record_failed_login(username)
            logger.warning(f"Invalid password attempt for user '{username}'.")
            raise ValueError("Invalid username or password.")

        # Successful login: reset failed attempts and generate token
        self._reset_failed_logins(username)
        user["last_login"] = datetime.datetime.utcnow()
        token = self._generate_token()
        self._session_store[token] = {
            "username": username,
            "created_at": datetime.datetime.utcnow(),
            "expires_at": datetime.datetime.utcnow() + datetime.timedelta(seconds=self._token_expiry_seconds),
        }
        logger.info(f"User '{username}' logged in successfully.")
        return token

    def logout(self, token: str) -> None:
        """
        Invalidates the session token.
        """
        if token in self._session_store:
            username = self._session_store[token]["username"]
            del self._session_store[token]
            logger.info(f"User '{username}' logged out.")
        else:
            logger.debug("Logout called with invalid or expired token.")

    def validate_token(self, token: str) -> Optional[Dict[str, Any]]:
        """
        Validates the session token and returns user profile if valid.
        Returns None if token is invalid or expired.
        """
        session_info = self._session_store.get(token)
        if not session_info:
            logger.debug("Token validation failed: token not found.")
            return None

        if session_info["expires_at"] < datetime.datetime.utcnow():
            logger.info(f"Token expired for user '{session_info['username']}'.")
            del self._session_store[token]
            return None

        user = self._user_store.get(session_info["username"])
        if not user or not user.get("is_active", True):
            logger.debug(f"Token validation failed: user '{session_info['username']}' inactive or missing.")
            return None

        return self._sanitize_user_profile(user)

    def update_profile(self, username: str, updates: Dict[str, Any]) -> Dict[str, Any]:
        """
        Updates user profile fields such as full_name and email.
        Raises ValueError if user not found or invalid updates.
        """
        username = username.strip().lower()
        user = self._user_store.get(username)
        if not user:
            logger.debug(f"Profile update failed: user '{username}' not found.")
            raise ValueError("User not found.")

        allowed_fields = {"full_name", "email"}
        for key, value in updates.items():
            if key in allowed_fields:
                if key == "email":
                    value = value.strip().lower()
                user[key] = value
            else:
                logger.debug(f"Ignored invalid profile update field '{key}' for user '{username}'.")

        user["profile_updated_at"] = datetime.datetime.utcnow()
        logger.info(f"User '{username}' profile updated.")
        return self._sanitize_user_profile(user)

    def change_password(self, username: str, current_password: str, new_password: str) -> None:
        """
        Changes the user's password after verifying the current password.
        Raises ValueError on failure.
        """
        username = username.strip().lower()
        user = self._user_store.get(username)
        if not user:
            logger.debug(f"Password change failed: user '{username}' not found.")
            raise ValueError("User not found.")

        if not self._verify_password(current_password, user["password_hash"]):
            logger.warning(f"Password change failed: incorrect current password for user '{username}'.")
            raise ValueError("Current password is incorrect.")

        if not new_password or len(new_password) < 8:
            logger.debug(f"Password change failed: new password too short for user '{username}'.")
            raise ValueError("New password must be at least 8 characters long.")

        user["password_hash"] = self._hash_password(new_password)
        user["profile_updated_at"] = datetime.datetime.utcnow()
        logger.info(f"User '{username}' changed password successfully.")

    def _record_failed_login(self, username: str) -> None:
        """
        Records a failed login attempt and locks account if threshold exceeded.
        """
        key = self._get_failed_attempts_cache_key(username)
        attempts = cache_get(key) or 0
        attempts += 1
        cache_set(key, attempts, expire=self._account_lock_duration)

        if attempts >= self._max_failed_attempts:
            lock_key = self._get_account_lock_cache_key(username)
            cache_set(lock_key, True, expire=self._account_lock_duration)
            logger.warning(f"Account '{username}' locked due to too many failed login attempts.")

    def _reset_failed_logins(self, username: str) -> None:
        """
        Resets the failed login attempts counter for the user.
        """
        key = self._get_failed_attempts_cache_key(username)
        lock_key = self._get_account_lock_cache_key(username)
        cache_delete(key)
        cache_delete(lock_key)

    def _is_account_locked(self, username: str) -> bool:
        """
        Checks if the user's account is currently locked.
        """
        lock_key = self._get_account_lock_cache_key(username)
        return bool(cache_get(lock_key))

    def _sanitize_user_profile(self, user: Dict[str, Any]) -> Dict[str, Any]:
        """
        Returns a sanitized copy of the user profile without sensitive fields.
        """
        sanitized = {
            "username": user.get("username"),
            "email": user.get("email"),
            "full_name": user.get("full_name"),
            "created_at": user.get("created_at").isoformat() if user.get("created_at") else None,
            "last_login": user.get("last_login").isoformat() if user.get("last_login") else None,
            "profile_updated_at": user.get("profile_updated_at").isoformat() if user.get("profile_updated_at") else None,
            "roles": user.get("roles", []),
            "is_active": user.get("is_active", True),
        }
        return sanitized