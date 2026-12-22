import os
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .platforms import MACOS, WINDOWS

CA_NAME = "AI Vault Local CA"
RENEW_BEFORE = timedelta(days=30)


def _write_private(path: Path, data: bytes) -> None:
    path.unlink(missing_ok=True)
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as f:
        f.write(data)


def _pem_key(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def _usage(**on: bool) -> x509.KeyUsage:
    names = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment", "key_agreement",
             "key_cert_sign", "crl_sign", "encipher_only", "decipher_only")
    return x509.KeyUsage(**{name: on.get(name, False) for name in names})


def _builder(subject: str, issuer: x509.Name, public_key, days: int) -> x509.CertificateBuilder:
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
    )


def _create_ca(directory: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CA_NAME)])
    cert = (
        _builder(CA_NAME, name, key.public_key(), 3650)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_usage(key_cert_sign=True, crl_sign=True), critical=True)
        # Even if this CA key is stolen, it cannot vouch for any site outside this machine.
        .add_extension(
            x509.NameConstraints(
                permitted_subtrees=[
                    x509.DNSName("localhost"),
                    x509.IPAddress(ip_network("127.0.0.1/32")),
                    x509.IPAddress(ip_network("::1/128")),
                ],
                excluded_subtrees=None,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    _write_private(directory / "ca.key", _pem_key(key))
    (directory / "ca.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _create_leaf(directory: Path) -> None:
    ca_key = serialization.load_pem_private_key((directory / "ca.key").read_bytes(), None)
    ca = x509.load_pem_x509_certificate((directory / "ca.pem").read_bytes())
    key = ec.generate_private_key(ec.SECP256R1())
    names = [x509.DNSName("localhost"), x509.DNSName("aivault.localhost"),
             x509.IPAddress(ip_address("127.0.0.1")), x509.IPAddress(ip_address("::1"))]
    cert = (
        _builder("localhost", ca.subject, key.public_key(), 397)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_usage(digital_signature=True), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    _write_private(directory / "server.key", _pem_key(key))
    (directory / "server.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def ensure_certificates(directory: Path) -> None:
    """Create the local CA once; issue or renew the server certificate when needed."""
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not (directory / "ca.key").exists() or not (directory / "ca.pem").exists():
        _create_ca(directory)
        (directory / "server.pem").unlink(missing_ok=True)
    leaf = directory / "server.pem"
    if leaf.exists() and (directory / "server.key").exists():
        expires = x509.load_pem_x509_certificate(leaf.read_bytes()).not_valid_after_utc
        if expires - datetime.now(UTC) > RENEW_BEFORE:
            return
    _create_leaf(directory)


def browser_stores(home: Path) -> list[Path]:
    """NSS databases used by Chrome/Chromium (one per user) and Firefox (one per profile)."""
    candidates = [home / ".pki/nssdb", *sorted((home / ".mozilla/firefox").glob("*/"))]
    return [p for p in candidates if (p / "cert9.db").exists()]


def trust(ca: Path, home: Path, remove: bool = False) -> list[str]:
    """Add the CA to the stores browsers read, without administrator rights. Returns the changed stores."""
    if WINDOWS:
        return _trust_windows(ca, remove)
    if MACOS:
        return _trust_macos(ca, home, remove)
    return _trust_nss(ca, home, remove)


def _fingerprint(ca: Path) -> str:
    return x509.load_pem_x509_certificate(ca.read_bytes()).fingerprint(hashes.SHA1()).hex()


def _trust_windows(ca: Path, remove: bool) -> list[str]:
    program = str(Path(os.environ["SYSTEMROOT"]) / "System32/certutil.exe")
    action = ["-delstore", "Root", _fingerprint(ca)] if remove else ["-addstore", "Root", str(ca)]
    # Windows shows its own confirmation dialog here.
    done = subprocess.run([program, "-user", *action], stdout=subprocess.DEVNULL).returncode == 0
    return ["Windows certificate store (current user)"] if done else []


def _trust_macos(ca: Path, home: Path, remove: bool) -> list[str]:
    keychain = str(home / "Library/Keychains/login.keychain-db")
    if remove:
        command = ["delete-certificate", "-t", "-Z", _fingerprint(ca).upper(), keychain]
    else:
        command = ["add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-k", keychain, str(ca)]
    # macOS asks for the login password here.
    done = subprocess.run(["/usr/bin/security", *command]).returncode == 0
    return [keychain] if done else []


def _trust_nss(ca: Path, home: Path, remove: bool) -> list[str]:
    certutil = shutil.which("certutil")
    if certutil is None:
        raise SystemExit("certutil not found. Install libnss3-tools (Debian, Ubuntu), nss-tools (Fedora) or nss (Arch)")
    changed = []
    for store in browser_stores(home):
        base = [certutil, "-d", f"sql:{store}", "-n", CA_NAME]
        # Drop an older copy first, otherwise certutil keeps two CAs under one name.
        dropped = subprocess.run([*base, "-D"], capture_output=True).returncode == 0
        if not remove:
            subprocess.run([*base, "-A", "-t", "C,,", "-i", str(ca)], check=True, capture_output=True)
        if dropped or not remove:
            changed.append(str(store))
    return changed
