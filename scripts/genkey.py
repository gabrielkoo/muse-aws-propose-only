import datetime, hashlib, os
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

base = os.path.expanduser('~/workspace/muse-aws-poc')
key = mldsa.MLDSA65PrivateKey.generate()

name = x509.Name([
    x509.NameAttribute(NameOID.COMMON_NAME, 'muse-gabriel'),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Gabriel Koo personal'),
    x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, 'Muse agent'),
])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (
    x509.CertificateBuilder()
    .subject_name(name)
    .issuer_name(name)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - datetime.timedelta(minutes=5))
    .not_valid_after(now + datetime.timedelta(days=90))
    .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
    .add_extension(x509.KeyUsage(
        digital_signature=True, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=True,
        crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
    .add_extension(x509.SubjectAlternativeName([
        x509.UniformResourceIdentifier('spiffe://example.com/muse'),
        x509.DNSName('muse.example.com'),
    ]), critical=False)
    .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    .sign(key, None)
)

key_path = os.path.join(base, 'muse-key.pem')
with open(key_path, 'wb') as f:
    f.write(key.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))
os.chmod(key_path, 0o600)

cert_pem = cert.public_bytes(serialization.Encoding.PEM)
with open(os.path.join(base, 'muse-cert.pem'), 'wb') as f:
    f.write(cert_pem)
with open(os.path.join(base, 'muse-public-key.pem'), 'wb') as f:
    f.write(key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo))

print('subject:', cert.subject.rfc4514_string())
print('issuer:', cert.issuer.rfc4514_string())
print('serial:', hex(cert.serial_number))
print('not_after:', cert.not_valid_after_utc.isoformat())
print('sig_alg:', cert.signature_algorithm_oid._name if hasattr(cert.signature_algorithm_oid,'_name') else cert.signature_algorithm_oid.dotted_string)
print('sha256 fingerprint:', hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest())
print('cert pem bytes:', len(cert_pem))
print('key file mode:', oct(os.stat(key_path).st_mode & 0o777))
