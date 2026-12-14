import ssl

from app.audit import tls_checker
from app.audit.tls_checker import _hostname_matches, inspect_tls


def test_hostname_matching_supports_wildcards_and_common_name():
    leaf = {
        "dns_names": ["*.example.com", "other.org"],
        "common_names": ["fallback.org"],
    }

    assert _hostname_matches("www.example.com", leaf) is True
    assert _hostname_matches("example.com", leaf) is False
    assert _hostname_matches("fallback.org", leaf) is True


def test_tls_summary_reports_protocol_cipher_and_chain(monkeypatch):
    leaf = {
        "subject": "CN=example.com",
        "issuer": "CN=Example CA",
        "not_after": "2099-01-01T00:00:00+00:00",
        "dns_names": ["example.com"],
        "common_names": [],
        "signature_algorithm": "1.2.840.113549.1.1.11",
        "key_size": 2048,
    }
    monkeypatch.setattr(
        tls_checker,
        "_probe",
        lambda host, port, timeout, verified: {
            "chain": [leaf],
            "protocol": "TLSv1.3",
            "cipher": "TLS_AES_128_GCM_SHA256",
        },
    )

    info = inspect_tls("example.com")

    assert info["certificate_valid"] is True
    assert info["protocol"] == "TLSv1.3"
    assert info["weak_protocol"] is False
    assert info["weak_cipher"] is False
    assert info["chain_length"] == 1
    assert info["chain_complete"] is False
    assert info["ocsp_stapling"] is None


def test_weak_protocol_and_cipher_are_flagged(monkeypatch):
    leaf = {
        "subject": "CN=example.com",
        "issuer": "CN=Example CA",
        "not_after": "2099-01-01T00:00:00+00:00",
        "dns_names": ["example.com"],
        "common_names": [],
    }
    monkeypatch.setattr(
        tls_checker,
        "_probe",
        lambda host, port, timeout, verified: {
            "chain": [leaf],
            "protocol": "TLSv1",
            "cipher": "DES-CBC3-SHA",
        },
    )

    info = inspect_tls("example.com")

    assert info["weak_protocol"] is True
    assert info["weak_cipher"] is True


def test_verification_failure_falls_back_to_unverified_probe(monkeypatch):
    calls = []

    def fake_probe(host, port, timeout, verified):
        calls.append(verified)
        if verified:
            raise ssl.SSLCertVerificationError("self signed certificate")
        return {
            "chain": [{
                "subject": "CN=example.com",
                "issuer": "CN=example.com",
                "not_after": "2099-01-01T00:00:00+00:00",
                "dns_names": ["example.com"],
                "common_names": [],
            }],
            "protocol": "TLSv1.3",
            "cipher": "TLS_AES_128_GCM_SHA256",
        }

    monkeypatch.setattr(tls_checker, "_probe", fake_probe)
    info = inspect_tls("example.com")

    assert calls == [True, False]
    assert info["certificate_valid"] is False
    assert info["self_signed"] is True
