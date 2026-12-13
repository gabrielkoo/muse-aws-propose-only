import datetime, hashlib, os, base64, json
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from dilithium_py.ml_dsa import ML_DSA_65

base='/home/hatch/workspace/muse-aws-poc'
now=datetime.datetime.now(datetime.timezone.utc)

def name(cn,ou):
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME,cn),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME,'Gabriel Koo personal'),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME,ou)])

# CA (private key deleted after signing leaf)
ca_key=mldsa.MLDSA65PrivateKey.generate()
ca_name=name('muse-gabriel-ca','Muse agent CA')
ca_cert=(x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
    .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
    .not_valid_before(now-datetime.timedelta(minutes=5))
    .not_valid_after(now+datetime.timedelta(days=365))
    .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
    .add_extension(x509.KeyUsage(digital_signature=False,content_commitment=False,key_encipherment=False,
        data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,
        encipher_only=False,decipher_only=False),critical=True)
    .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),critical=False)
    .sign(ca_key,None))

# Leaf
leaf_key=mldsa.MLDSA65PrivateKey.generate()
leaf_name=name('muse-gabriel','Muse agent')
leaf_cert=(x509.CertificateBuilder().subject_name(leaf_name).issuer_name(ca_name)
    .public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
    .not_valid_before(now-datetime.timedelta(minutes=5))
    .not_valid_after(now+datetime.timedelta(days=90))
    .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
    .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,
        data_encipherment=False,key_agreement=False,key_cert_sign=False,crl_sign=False,
        encipher_only=False,decipher_only=False),critical=True)
    .add_extension(x509.SubjectAlternativeName([
        x509.UniformResourceIdentifier('spiffe://example.com/muse'),
        x509.DNSName('muse.example.com')]),critical=False)
    .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),critical=False)
    .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False)
    .sign(ca_key,None))

# write public certs
open(f'{base}/muse-ca-cert.pem','wb').write(ca_cert.public_bytes(serialization.Encoding.PEM))
open(f'{base}/muse-leaf-cert.pem','wb').write(leaf_cert.public_bytes(serialization.Encoding.PEM))
# chain file leaf+ca for helper
open(f'{base}/muse-chain.pem','wb').write(
    leaf_cert.public_bytes(serialization.Encoding.PEM)+ca_cert.public_bytes(serialization.Encoding.PEM))
open(f'{base}/muse-public-key.pem','wb').write(leaf_key.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

# leaf key seed format (0600)
p=f'{base}/muse-leaf-key.pem'
open(p,'wb').write(leaf_key.private_bytes(serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
os.chmod(p,0o600)

# leaf key both format for aws_signing_helper (0600)
seed=leaf_key.private_bytes_raw()
pk,sk=ML_DSA_65.key_derive(seed)
assert pk==leaf_key.public_key().public_bytes_raw()
def der_len(n):
    if n<128: return bytes([n])
    b=n.to_bytes((n.bit_length()+7)//8,'big'); return bytes([0x80|len(b)])+b
def tlv(t,c): return bytes([t])+der_len(len(c))+c
def octet(b): return tlv(0x04,b)
def seq(*parts): return tlv(0x30,b''.join(parts))
oid=bytes.fromhex('0609608648016503040312')
der=seq(tlv(0x02,b'\x00'), seq(oid), octet(seq(octet(seed),octet(sk))))
pem=b'-----BEGIN PRIVATE KEY-----\n'+base64.encodebytes(der)+b'-----END PRIVATE KEY-----\n'
p2=f'{base}/muse-leaf-key-both.pem'
open(p2,'wb').write(pem); os.chmod(p2,0o600)

print('CA subject:',ca_cert.subject.rfc4514_string())
print('CA sha256:',hashlib.sha256(ca_cert.public_bytes(serialization.Encoding.DER)).hexdigest())
print('leaf subject:',leaf_cert.subject.rfc4514_string())
print('leaf issuer:',leaf_cert.issuer.rfc4514_string())
print('leaf not_after:',leaf_cert.not_valid_after_utc.isoformat())
print('leaf sha256:',hashlib.sha256(leaf_cert.public_bytes(serialization.Encoding.DER)).hexdigest())
print('CA private key: generated in memory only, not written to disk')
