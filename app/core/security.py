"""SSRF protection and URL security validation."""
import ipaddress
import socket
import re
from urllib.parse import urlparse, urlunparse
from typing import Optional, Tuple


class URLValidationError(Exception):
    pass


class SecurityValidator:
    BLOCKED_SCHEMES = {"file", "ftp", "gopher", "javascript", "data", "vbscript"}
    BLOCKED_HOSTS = {"localhost", "localdomain", "test", "example"}
    PRIVATE_NETWORKS = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("fc00::/7"),
    ]

    @classmethod
    def _check_ip_obj(cls, ip) -> bool:
        if ip.version == 6 and getattr(ip, "ipv4_mapped", None) is not None:
            ip = ip.ipv4_mapped
        if ip.is_loopback or ip.is_private or ip.is_reserved or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            return True
        for network in cls.PRIVATE_NETWORKS:
            if ip in network:
                return True
        return False

    @classmethod
    def is_private_ip(cls, host: str) -> bool:
        # Literal IP
        try:
            ip = ipaddress.ip_address(host)
            return cls._check_ip_obj(ip)
        except ValueError:
            pass
        # Hostname: resolve and check all addresses (DNS rebinding protection)
        try:
            infos = socket.getaddrinfo(host, None)
        except socket.gaierror:
            return False
        for info in infos:
            sockaddr = info[4]
            addr = sockaddr[0]
            try:
                ip = ipaddress.ip_address(addr.split("%")[0])
            except ValueError:
                continue
            if cls._check_ip_obj(ip):
                return True
        return False

    @classmethod
    def is_blocked_host(cls, host: str) -> bool:
        host_lower = host.lower()
        if host_lower in cls.BLOCKED_HOSTS:
            return True
        # Block localhost variants
        if "localhost" in host_lower or host_lower.startswith("127.") or host_lower.startswith("0.0.0.0"):
            return True
        if host_lower == "::1" or host_lower.startswith("[::1]"):
            return True
        # Block metadata endpoints
        metadata_hosts = ["metadata.google.internal", "metadata", "169.254.169.254"]
        for mh in metadata_hosts:
            if mh in host_lower:
                return True
        return False

    @classmethod
    def normalize_url(cls, url: str) -> str:
        url = url.strip()
        if not url:
            raise URLValidationError("URL is empty")
        # Add https scheme if missing and no scheme present
        if "://" not in url:
            url = "https://" + url
        parsed = urlparse(url)
        # Reject non-http(s) schemes
        if parsed.scheme not in {"http", "https"}:
            raise URLValidationError(f"Scheme '{parsed.scheme}' is not allowed")
        # Reject credentials embedded in URL
        if parsed.username or parsed.password:
            raise URLValidationError("Credentials in URL are not allowed")
        host = parsed.hostname
        if host is None:
            raise URLValidationError("Invalid host")
        if cls.is_blocked_host(host):
            raise URLValidationError(f"Host '{host}' is blocked for security reasons")
        # Block private/reserved IPs (literal and resolved)
        if cls.is_private_ip(host):
            raise URLValidationError(f"Private or reserved IP address '{host}' is not allowed")
        # Prevent port-based bypasses for localhost
        if parsed.port is not None:
            pass  # ports allowed but host must still be valid public
        # Rebuild clean URL
        netloc = host
        if parsed.port is not None:
            netloc += f":{parsed.port}"
        return urlunparse((parsed.scheme, netloc, parsed.path or "/", parsed.params, parsed.query, parsed.fragment))

    @classmethod
    def validate_redirect_target(cls, current_url: str, redirect_url: str, redirect_depth: int = 0) -> str:
        if redirect_depth > 5:
            raise URLValidationError("Too many redirects")
        parsed = urlparse(redirect_url)
        host = parsed.hostname
        if host is None:
            raise URLValidationError("Redirect target has no host")
        if parsed.scheme not in {"http", "https"}:
            raise URLValidationError(f"Redirect scheme '{parsed.scheme}' not allowed")
        if cls.is_blocked_host(host):
            raise URLValidationError(f"Redirect to blocked host '{host}'")
        if cls.is_private_ip(host):
            raise URLValidationError(f"Redirect to private IP '{host}'")
        return redirect_url
