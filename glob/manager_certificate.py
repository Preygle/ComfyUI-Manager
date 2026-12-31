import datetime
import ipaddress
import os
import re
import socket

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

DAYS = 365
HOST_NAME = re.compile(r'([a-z0-9-]+\.)*[a-z0-9-]*[a-z-][a-z0-9-]*')


def _write_new(path, data, mode):
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), 'wb') as file:
        file.write(data)


def _given_name(host):
    try:
        return x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        if not HOST_NAME.fullmatch(host.lower()):
            raise ValueError(f'{host!r} is neither an IP address nor a name of letters, digits, hyphens and dots. Give it without https:// and without a port')
        return x509.DNSName(host.lower())


def make_cert(folder, more_hosts=()):
    given = [_given_name(host) for host in more_hosts]
    key_path, cert_path = os.path.join(folder, 'key.pem'), os.path.join(folder, 'cert.pem')
    for path in (key_path, cert_path):
        if os.path.exists(path):
            raise FileExistsError(path)

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'ComfyUI')])
    # the name of a computer may have letters that a certificate cannot name
    hosts = {'localhost', *filter(str.isascii, [socket.gethostname()])}
    addresses = ['127.0.0.1', '::1']
    own = [*map(x509.DNSName, sorted(hosts)), *(x509.IPAddress(ipaddress.ip_address(a)) for a in addresses)]
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=DAYS))
        .add_extension(x509.SubjectAlternativeName(dict.fromkeys(own + given)), critical=False)
        .sign(key, hashes.SHA256())
    )

    os.makedirs(folder, exist_ok=True)
    _write_new(key_path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), 0o600)
    _write_new(cert_path, certificate.public_bytes(serialization.Encoding.PEM), 0o644)
