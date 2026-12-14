"""Deep TLS inspection using the standard library and cryptography for DER parsing."""
from __future__ import annotations

import datetime
import hashlib
import ssl

from cryptography import x509
from cryptography.x509.oid import NameOID

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
WEAK_CIPHER_MARKERS = (
    "RC4", "3DES", "DES", "NULL", "MD5", "EXPORT", "ANON", "SEED", "IDEA",
)

LIMITATIONS = [
    "OCSP-stapling недоступен через stdlib ssl",
    "Certificate Transparency требует внешнего CT-Log запроса",
    "DNSSEC-валидация не выполняется stdlib-резолвером",
]


def _cert_summary(der: bytes) -> dict[str, object]:
    cert = x509.load_der_x509_certificate(der)
    key = None
    try:
        key = cert.public_key()
    except (ValueError, TypeError):
        key = None
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        dns_names = list(san.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        dns_names = []
    common_names = [
        value.value
        for value in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    ]
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial_number": format(cert.serial_number, "x"),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "sha256_fingerprint": hashlib.sha256(der).hexdigest(),
        "signature_algorithm": cert.signature_algorithm_oid.dotted_string,
        "key_size": getattr(key, "key_size", None),
        "dns_names": dns_names,
        "common_names": common_names,
    }


def _hostname_matches(host: str, leaf: dict[str, object]) -> bool:
    names = [str(name) for name in (leaf.get("dns_names") or [])]
    names += [str(name) for name in (leaf.get("common_names") or [])]
    host_lower = host.lower()
    for name in names:
        name_lower = name.lower()
        if name_lower.startswith("*."):
            suffix = name_lower[2:]
            if host_lower.endswith("." + suffix):
                return True
        elif name_lower == host_lower:
            return True
    return False


def _probe(host: str, port: int, timeout: float, verified: bool) -> dict[str, object]:
    if verified:
        context = ssl.create_default_context()
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    with (
        ssl.create_connection((host, port), timeout=timeout) as raw_socket,
        context.wrap_socket(raw_socket, server_hostname=host) as socket,
    ):
        chain_der: list[bytes] = []
        chain_getter = getattr(socket, "get_unverified_chain", None)
        if chain_getter is not None:
            chain_der = list(chain_getter() or [])
        if not chain_der:
            leaf_der = socket.getpeercert(binary_form=True)
            if leaf_der:
                chain_der = [leaf_der]
        chain = []
        for der in chain_der:
            try:
                chain.append(_cert_summary(der))
            except ValueError:
                continue
        cipher_info = socket.cipher()
        return {
            "chain": chain,
            "protocol": socket.version(),
            "cipher": cipher_info[0] if cipher_info else None,
        }


def inspect_tls(host: str, port: int = 443, timeout: float = 5.0) -> dict[str, object]:
    result: dict[str, object] = {
        "certificate_valid": None,
        "certificate_days_remaining": None,
        "protocol": None,
        "cipher": None,
        "weak_protocol": None,
        "weak_cipher": None,
        "chain_length": None,
        "chain_complete": None,
        "chain": [],
        "self_signed": None,
        "wildcard": None,
        "hostname_match": None,
        "subject_alt_names": [],
        "signature_algorithm": None,
        "key_size": None,
        "ocsp_stapling": None,
        "certificate_transparency": None,
        "dnssec": None,
        "limitations": list(LIMITATIONS),
        "errors": [],
    }

    verified = True
    try:
        probe = _probe(host, port, timeout, verified=True)
    except ssl.SSLCertVerificationError as exc:
        verified = False
        result["certificate_valid"] = False
        result["errors"].append(f"TLS verification failed: {exc}")
        try:
            probe = _probe(host, port, timeout, verified=False)
        except (ssl.SSLError, OSError) as second_exc:
            result["errors"].append(f"TLS details unavailable: {second_exc}")
            return result
    except (ssl.SSLError, OSError) as exc:
        result["errors"].append(f"TLS details unavailable: {exc}")
        return result

    chain = list(probe.get("chain") or [])
    leaf = chain[0] if chain else {}
    protocol = probe.get("protocol")
    cipher = probe.get("cipher") or ""

    result.update({
        "certificate_valid": verified,
        "protocol": protocol,
        "cipher": cipher or None,
        "weak_protocol": protocol in WEAK_PROTOCOLS if protocol else None,
        "weak_cipher": (
            any(marker in cipher.upper() for marker in WEAK_CIPHER_MARKERS)
            if cipher else None
        ),
        "chain": chain,
        "chain_length": len(chain),
        "self_signed": (
            leaf.get("subject") == leaf.get("issuer") if leaf else None
        ),
        "wildcard": (
            any(str(name).startswith("*.") for name in leaf.get("dns_names") or [])
            if leaf else None
        ),
        "hostname_match": _hostname_matches(host, leaf) if leaf else None,
        "subject_alt_names": leaf.get("dns_names") or [],
        "signature_algorithm": leaf.get("signature_algorithm"),
        "key_size": leaf.get("key_size"),
    })
    if result["self_signed"] is False:
        result["chain_complete"] = len(chain) >= 2

    not_after = leaf.get("not_after")
    if isinstance(not_after, str):
        try:
            expires = datetime.datetime.fromisoformat(not_after)
            now = datetime.datetime.now(datetime.UTC)
            result["certificate_days_remaining"] = max(
                0, (expires - now).days
            )
        except ValueError:
            pass
    return result
