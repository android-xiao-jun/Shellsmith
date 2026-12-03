#!/usr/bin/env python3
"""参考实现：业务登录证明的挑战一次性消费、并发、绑定与撤销版本规则。"""
import base64
import hashlib
import importlib.util
import json
import sys
import tempfile
import threading
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verifier = load('verify_business_login_proof', ROOT / 'docs/examples/verify_business_login_proof.py')
sys.modules['verify_business_login_proof'] = verifier
reference = load('business_login_reference', ROOT / 'docs/examples/business_login_reference.py')

ENDPOINT = 'https://keys.example'
AUDIENCE = 'https://business.example'
PACKAGE = 'com.example.app'
CERT = 'A' * 64


def make_proof(private, attempt, now):
    public = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    proof = {
        'version': 1, 'purpose': verifier.PURPOSE, 'byos_endpoint': ENDPOINT,
        'audience': AUDIENCE, 'attempt_id': attempt['attempt_id'], 'nonce': attempt['nonce'],
        'issued_at': attempt['issued_at'], 'expires_at': attempt['expires_at'],
        'package_name': PACKAGE, 'certificate_sha256': CERT,
        'installation_id': hashlib.sha256(public).hexdigest(),
        'public_key': base64.b64encode(public).decode(),
        'signature_algorithm': 'ECDSA_P256_SHA256_DER',
    }
    canonical = '\n'.join([verifier.PURPOSE] + [str(proof[name]) for name in verifier.FIELDS]).encode()
    proof['signature'] = base64.b64encode(private.sign(canonical, ec.ECDSA(hashes.SHA256()))).decode()
    return json.dumps(proof), proof


def check_device_proof(path):
    """用真实设备导出的公开证明跑同一服务端事务，验证客户端→服务端跨语言闭环。"""
    proof = json.loads(Path(path).read_text())
    with tempfile.TemporaryDirectory(prefix='business-login-device-') as directory:
        conn = reference.connect(Path(directory) / 'device.sqlite3')
        now = proof['issued_at']
        public = base64.b64decode(proof['public_key'])
        reference.approve_installation(conn, proof['installation_id'], public, now)
        conn.execute(
            'INSERT INTO login_attempts (attempt_id, user_id, byos_endpoint, audience, package_name, '
            'certificate_sha256, nonce, issued_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            (proof['attempt_id'], 'device-user', proof['byos_endpoint'], proof['audience'],
             proof['package_name'], proof['certificate_sha256'], proof['nonce'],
             proof['issued_at'], proof['expires_at']))
        sid = reference.complete_attempt(conn, proof['attempt_id'], json.dumps(proof), now)
        assert reference.session_allowed(conn, sid)
        try:
            reference.complete_attempt(conn, proof['attempt_id'], json.dumps(proof), now)
            raise AssertionError('设备证明被重复消费')
        except ValueError:
            pass
        print('设备导出证明通过参考服务端事务：验签、挑战消费、安装绑定与重放拒绝')


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--device-proof':
        check_device_proof(sys.argv[2])
        return
    with tempfile.TemporaryDirectory(prefix='business-login-') as directory:
        db = Path(directory) / 'reference.sqlite3'
        reference.connect(db).close()
        private = ec.generate_private_key(ec.SECP256R1())
        public = private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        identity = hashlib.sha256(public).hexdigest()
        now = 1_700_000_000

        conn = reference.connect(db)
        reference.approve_installation(conn, identity, public, now)
        attempt = reference.create_attempt(
            conn, user_id='user-1', byos_endpoint=ENDPOINT, audience=AUDIENCE,
            package_name=PACKAGE, certificate_sha256=CERT, now=now, ttl=60)
        proof_json, proof = make_proof(private, attempt, now)
        sid = reference.complete_attempt(conn, attempt['attempt_id'], proof_json, now)
        assert reference.session_allowed(conn, sid)
        try:
            reference.complete_attempt(conn, attempt['attempt_id'], proof_json, now)
            raise AssertionError('接受重复完成')
        except ValueError:
            pass

        # 篡改证明不能消费挑战；随后正确证明仍可完成。
        attempt = reference.create_attempt(
            conn, user_id='user-1', byos_endpoint=ENDPOINT, audience=AUDIENCE,
            package_name=PACKAGE, certificate_sha256=CERT, now=now, ttl=60)
        good_json, good = make_proof(private, attempt, now)
        tampered = dict(good)
        tampered['nonce'] = 'A' * 43
        try:
            reference.complete_attempt(conn, attempt['attempt_id'], json.dumps(tampered), now)
            raise AssertionError('接受篡改证明')
        except ValueError:
            pass
        sid = reference.complete_attempt(conn, attempt['attempt_id'], good_json, now)
        assert reference.session_allowed(conn, sid)

        # 两个连接并发完成同一挑战，最多一个成功。
        attempt = reference.create_attempt(
            conn, user_id='user-1', byos_endpoint=ENDPOINT, audience=AUDIENCE,
            package_name=PACKAGE, certificate_sha256=CERT, now=now, ttl=60)
        proof_json, _ = make_proof(private, attempt, now)
        barrier = threading.Barrier(2)
        outcomes = []

        def worker():
            local = reference.connect(db)
            barrier.wait()
            try:
                outcomes.append(reference.complete_attempt(local, attempt['attempt_id'], proof_json, now))
            except Exception:
                outcomes.append(None)
            finally:
                local.close()

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads: thread.start()
        for thread in threads: thread.join()
        assert sum(value is not None for value in outcomes) == 1, outcomes

        # 撤销在事务内锁定会话；旧 restore 不能覆盖新版本。
        event = {'project': 'recorder', 'environment': 'test', 'installation_id': identity,
                 'version': 2, 'action': 'revoke'}
        result = reference.apply_revocation(
            conn, project='recorder', environment='test', installation_id=identity,
            version=2, action='revoke', idempotency_key='event-2', event=event)
        assert result == {'confirmed': True, 'version': 2}
        assert not reference.session_allowed(conn, sid)
        attempt = reference.create_attempt(
            conn, user_id='user-1', byos_endpoint=ENDPOINT, audience=AUDIENCE,
            package_name=PACKAGE, certificate_sha256=CERT, now=now, ttl=60)
        proof_json, _ = make_proof(private, attempt, now)
        try:
            reference.complete_attempt(conn, attempt['attempt_id'], proof_json, now)
            raise AssertionError('撤销安装仍可登录')
        except ValueError:
            pass
        try:
            reference.apply_revocation(
                conn, project='recorder', environment='test', installation_id=identity,
                version=1, action='restore', idempotency_key='event-1',
                event={'project': 'recorder', 'environment': 'test', 'installation_id': identity,
                       'version': 1, 'action': 'restore'})
            raise AssertionError('旧 restore 覆盖了新版本')
        except ValueError:
            pass
        reference.apply_revocation(
            conn, project='recorder', environment='test', installation_id=identity,
            version=3, action='restore', idempotency_key='event-3',
            event={'project': 'recorder', 'environment': 'test', 'installation_id': identity,
                   'version': 3, 'action': 'restore'})
        # 恢复安装风险状态不复活旧会话，但允许新登录。
        assert not reference.session_allowed(conn, sid)
        attempt = reference.create_attempt(
            conn, user_id='user-1', byos_endpoint=ENDPOINT, audience=AUDIENCE,
            package_name=PACKAGE, certificate_sha256=CERT, now=now, ttl=60)
        proof_json, _ = make_proof(private, attempt, now)
        sid = reference.complete_attempt(conn, attempt['attempt_id'], proof_json, now)
        assert reference.session_allowed(conn, sid)

        # 幂等重试确认同一版本；同键不同事件拒绝。
        assert reference.apply_revocation(
            conn, project='recorder', environment='test', installation_id=identity,
            version=2, action='revoke', idempotency_key='event-2', event=event) == {
                'confirmed': True, 'version': 3}
        try:
            reference.apply_revocation(
                conn, project='recorder', environment='test', installation_id=identity,
                version=4, action='revoke', idempotency_key='event-2',
                event=dict(event, version=4))
            raise AssertionError('幂等键被用于不同事件')
        except ValueError:
            pass
        conn.close()
        print('业务登录参考事务通过：一次性挑战、并发唯一成功、安装绑定、撤销与版本幂等')


if __name__ == '__main__':
    main()
