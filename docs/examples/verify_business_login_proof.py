"""业务登录持钥证明的验签参考；调用方负责可信账号、批准状态及事务内消费挑战。"""
import base64
import hashlib
import hmac
import json
import re
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

PURPOSE = 'shellsmith-business-login-v1'
FIELDS = ('byos_endpoint', 'audience', 'attempt_id', 'nonce', 'issued_at', 'expires_at',
          'package_name', 'certificate_sha256', 'installation_id', 'public_key')


def _object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('重复证明字段')
        value[key] = item
    return value


def verify_business_login_proof(proof_json, attempt, approved_installation_id, now, approved_spki_der=None):
    """attempt 来自服务端存储；公钥和安装 ID 来自当前已批准的 BYOS 记录。"""
    if not isinstance(proof_json, (str, bytes)) or len(proof_json) > 8192:
        raise ValueError('证明大小无效')
    proof = json.loads(proof_json, object_pairs_hook=_object)
    if not isinstance(proof, dict) or set(proof) != set(FIELDS) | {'version', 'purpose', 'signature_algorithm', 'signature'}:
        raise ValueError('证明字段无效')
    if type(proof['version']) is not int or proof['version'] != 1 or proof['purpose'] != PURPOSE or proof['signature_algorithm'] != 'ECDSA_P256_SHA256_DER':
        raise ValueError('证明协议无效')
    for name in FIELDS:
        if name in ('issued_at', 'expires_at'):
            if type(proof[name]) is not int:
                raise ValueError('证明时间类型无效')
        elif not isinstance(proof[name], str) or '\n' in proof[name] or '\r' in proof[name]:
            raise ValueError('证明字符串无效')
        if name not in ('installation_id', 'public_key') and proof[name] != attempt[name]:
            raise ValueError('证明与登录尝试不符')
    if type(now) is not int or not 0 <= proof['issued_at'] <= now + 30 or not now < proof['expires_at'] <= 4102444800 or not 0 < proof['expires_at'] - proof['issued_at'] <= 120:
        raise ValueError('证明已过期或时限无效')
    if not re.fullmatch(r'[A-Za-z0-9_-]{16,128}', proof['attempt_id']) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', proof['nonce']):
        raise ValueError('挑战编码无效')
    if base64.urlsafe_b64encode(base64.urlsafe_b64decode(proof['nonce'] + '=')).rstrip(b'=').decode() != proof['nonce']:
        raise ValueError('挑战编码不规范')
    encoded_public = proof['public_key']
    if len(encoded_public) > 2048:
        raise ValueError('公钥长度无效')
    candidate = base64.b64decode(encoded_public, validate=True)
    if len(candidate) > 1024 or base64.b64encode(candidate).decode('ascii') != encoded_public:
        raise ValueError('公钥编码无效')
    if approved_spki_der is not None and not hmac.compare_digest(candidate, approved_spki_der):
        raise ValueError('公钥与批准记录不符')
    expected_id = hashlib.sha256(candidate).hexdigest()
    if not hmac.compare_digest(expected_id, approved_installation_id) or not hmac.compare_digest(expected_id, proof['installation_id']):
        raise ValueError('安装身份不符')
    public = serialization.load_der_public_key(candidate)
    if not isinstance(public, ec.EllipticCurvePublicKey) or not isinstance(public.curve, ec.SECP256R1):
        raise ValueError('公钥算法无效')
    encoded = proof['signature']
    if not isinstance(encoded, str) or len(encoded) > 128:
        raise ValueError('签名编码无效')
    signature = base64.b64decode(encoded, validate=True)
    if base64.b64encode(signature).decode('ascii') != encoded:
        raise ValueError('签名编码不规范')
    canonical = '\n'.join([PURPOSE] + [str(proof[name]) for name in FIELDS]).encode('utf-8')
    # SHA256withECDSA 对规范串做一次 SHA-256；签名是 ASN.1 DER，非 JWS 的 64 字节 R||S。
    public.verify(signature, canonical, ec.ECDSA(hashes.SHA256()))
    return expected_id
