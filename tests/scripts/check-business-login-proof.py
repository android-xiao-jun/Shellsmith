#!/usr/bin/env python3
"""检查验签参考实现；可追加 Java 或设备生成的公开证明 JSON。"""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('proof', root / 'docs/examples/verify_business_login_proof.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def check(proof, now):
    attempt = {name: proof[name] for name in module.FIELDS if name not in ('installation_id', 'public_key')}
    public = base64.b64decode(proof['public_key'])
    identity = proof['installation_id']
    verify = module.verify_business_login_proof
    assert verify(json.dumps(proof), attempt, identity, now, public) == identity

    def reject(value, **options):
        try:
            verify(value if isinstance(value, str) else json.dumps(value), attempt,
                   options.get('identity', identity), options.get('now', now), options.get('public', public))
        except (ValueError, InvalidSignature):
            return
        raise AssertionError('接受无效证明')

    for name in proof:
        altered = dict(proof)
        altered[name] = proof[name] + 1 if type(proof[name]) is int else proof[name] + 'x'
        reject(altered)
    reject(proof, now=proof['expires_at'])
    reject(proof, identity='0' * 64)
    reject(proof, public=b'wrong-key')
    reject(dict(proof, issued_at=True))
    reject(dict(proof, extra='ignored'))
    reject(json.dumps(proof)[:-1] + ',"version":1}')
    print('证明验签、字段篡改、过期、错误安装与重复字段检查通过')


if __name__ == '__main__':
    if len(sys.argv) == 2:
        vector = json.loads(Path(sys.argv[1]).read_text())
        check(vector, vector['issued_at'])
    else:
        private = ec.generate_private_key(ec.SECP256R1())
        public = private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        proof = dict(version=1, purpose=module.PURPOSE, byos_endpoint='https://keys.example',
                     audience='https://business.example', attempt_id='0123456789abcdef', nonce='A' * 43,
                     issued_at=1700000000, expires_at=1700000060, package_name='com.example.app',
                     certificate_sha256='A' * 64, installation_id=hashlib.sha256(public).hexdigest(),
                     public_key=base64.b64encode(public).decode(), signature_algorithm='ECDSA_P256_SHA256_DER')
        canonical = '\n'.join([module.PURPOSE] + [str(proof[name]) for name in module.FIELDS]).encode()
        proof['signature'] = base64.b64encode(private.sign(canonical, ec.ECDSA(hashes.SHA256()))).decode()
        check(proof, 1700000000)
