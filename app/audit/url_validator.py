"""Secure URL validation for audit requests."""
from urllib.parse import urlparse
from app.core.security import SecurityValidator, URLValidationError


class URLValidator:
    @staticmethod
    def validate(url: str) -> str:
        return SecurityValidator.normalize_url(url)

    @staticmethod
    def is_safe(url: str) -> bool:
        try:
            SecurityValidator.normalize_url(url)
            return True
        except URLValidationError:
            return False
