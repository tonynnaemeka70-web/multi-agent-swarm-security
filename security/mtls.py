import ssl
from pathlib import Path
from cryptography import x509


PROJECT_ROOT = Path(__file__).resolve().parent.parent

CA_CERT = PROJECT_ROOT / "security" / "certs" / "ca" / "root_ca.crt"

CERT_DIR = PROJECT_ROOT / "security" / "certs" / "services"


def get_peer_certificate_subject(environ):
    """
    Extract the subject DN from the verified TLS client certificate.
    """

    certificate_pem = environ.get("SSL_CLIENT_CERT")

    if not certificate_pem:
        return None

    try:
        certificate = x509.load_pem_x509_certificate(
            certificate_pem.encode("ascii")
        )

        return certificate.subject.rfc4514_string()

    except (ValueError, TypeError, UnicodeError):
        return None


def create_server_context(service_name):
    """
    Create an HTTPS server context that requires
    clients to present a certificate signed by our Root CA.
    """

    cert_file = CERT_DIR / f"{service_name}.crt"
    key_file = CERT_DIR / f"{service_name}.key"

    context = ssl.create_default_context(
        ssl.Purpose.CLIENT_AUTH
    )

    context.load_cert_chain(
        certfile=str(cert_file),
        keyfile=str(key_file)
    )

    context.load_verify_locations(
        cafile=str(CA_CERT)
    )

    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    return context


def create_client_context(service_name):
    """
    Create an HTTPS client context that presents
    its own certificate and verifies the server certificate.
    """

    cert_file = CERT_DIR / f"{service_name}.crt"
    key_file = CERT_DIR / f"{service_name}.key"

    context = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH,
        cafile=str(CA_CERT)
    )

    context.load_cert_chain(
        certfile=str(cert_file),
        keyfile=str(key_file)
    )

    context.minimum_version = ssl.TLSVersion.TLSv1_2

    return context
