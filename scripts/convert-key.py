import os, base64
from cryptography.hazmat.primitives import serialization
from dilithium_py.ml_dsa import ML_DSA_65

base='/home/hatch/workspace/muse-aws-poc'
k=serialization.load_pem_private_key(open(f'{base}/muse-key.pem','rb').read(),None)
seed=k.private_bytes_raw()
pk, sk = ML_DSA_65.key_derive(seed)
print('seed',len(seed),'pk',len(pk),'sk expanded',len(sk))
print('pk matches cert key:', pk == k.public_key().public_bytes_raw())

def der_len(n):
    if n<128: return bytes([n])
    b=n.to_bytes((n.bit_length()+7)//8,'big')
    return bytes([0x80|len(b)])+b
def tlv(tag, content):
    return bytes([tag])+der_len(len(content))+content
def octet(b): return tlv(0x04,b)
def seq(*parts): return tlv(0x30,b''.join(parts))

oid=bytes.fromhex('0609608648016503040312')  # 2.16.840.1.101.3.4.3.18 ML-DSA-65
alg=seq(oid)
version=tlv(0x02,b'\x00')

both=seq(octet(seed), octet(sk))
expanded=octet(sk)
for name, inner in [('both',both),('expanded',expanded)]:
    der=seq(version, alg, octet(inner))
    pem=b'-----BEGIN PRIVATE KEY-----\n'+base64.encodebytes(der)+b'-----END PRIVATE KEY-----\n'
    path=f'{base}/muse-key-{name}.pem'
    open(path,'wb').write(pem)
    os.chmod(path,0o600)
    print(name,'der bytes',len(der),'written')
