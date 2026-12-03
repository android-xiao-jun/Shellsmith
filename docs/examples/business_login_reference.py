"""业务登录持钥证明的服务端事务参考实现（标准库 sqlite3 + cryptography）。

不是可直接部署的业务后端：账号认证、会员/额度、真实审批数据源和网关接入仍由
接入方实现。本模块只演示文档要求的挑战一次性消费、安装绑定、防重放和撤销版本
规则，便于后端实现者对照编写事务与测试。
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import sqlite3
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_business_login_proof as proof_verifier

SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS approved_installations (
    installation_id TEXT PRIMARY KEY,
    spki_der BLOB NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('approved', 'revoked')),
    version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS login_attempts (
    attempt_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    byos_endpoint TEXT NOT NULL,
    audience TEXT NOT NULL,
    package_name TEXT NOT NULL,
    certificate_sha256 TEXT NOT NULL,
    nonce TEXT NOT NULL UNIQUE,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    session_id TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    installation_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE TABLE IF NOT EXISTS installation_state (
    project TEXT NOT NULL,
    environment TEXT NOT NULL,
    installation_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('approved', 'restricted', 'revoked')),
    event_sha256 TEXT NOT NULL,
    PRIMARY KEY (project, environment, installation_id)
);
CREATE TABLE IF NOT EXISTS revocation_events (
    source TEXT NOT NULL,
    project TEXT NOT NULL,
    environment TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    installation_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    action TEXT NOT NULL,
    event_sha256 TEXT NOT NULL,
    PRIMARY KEY (source, project, environment, idempotency_key)
);
"""


def connect(path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path, isolation_level=None, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def _attempt_json(row: sqlite3.Row) -> dict:
    return {name: row[name] for name in (
        'byos_endpoint', 'audience', 'attempt_id', 'nonce', 'issued_at', 'expires_at',
        'package_name', 'certificate_sha256')}


def create_attempt(conn, *, user_id, byos_endpoint, audience, package_name,
                   certificate_sha256, now=None, ttl=60) -> dict:
    if not 1 <= ttl <= 120:
        raise ValueError('挑战有效期必须为 1～120 秒')
    now = int(time.time() if now is None else now)
    attempt = {
        'version': 1,
        'audience': audience,
        'attempt_id': secrets.token_urlsafe(24),
        'nonce': base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b'=').decode(),
        'issued_at': now,
        'expires_at': now + ttl,
    }
    conn.execute(
        'INSERT INTO login_attempts (attempt_id, user_id, byos_endpoint, audience, package_name, '
        'certificate_sha256, nonce, issued_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
        (attempt['attempt_id'], user_id, byos_endpoint, audience, package_name,
         certificate_sha256, attempt['nonce'], now, now + ttl))
    return attempt


def approve_installation(conn, installation_id: str, spki_der: bytes, now: int) -> None:
    conn.execute(
        'INSERT INTO approved_installations (installation_id, spki_der, status, version) '
        'VALUES (?, ?, ?, ?) ON CONFLICT(installation_id) DO UPDATE SET '
        'spki_der=excluded.spki_der, status=excluded.status, version=excluded.version',
        (installation_id, spki_der, 'approved', 1))


def complete_attempt(conn, attempt_id: str, proof_json: str, now: int | None = None) -> str:
    """事务内验签、原子消费挑战并创建绑定会话；并发完成至多成功一次。"""
    now = int(time.time() if now is None else now)
    conn.execute('BEGIN IMMEDIATE')
    try:
        row = conn.execute('SELECT * FROM login_attempts WHERE attempt_id=?', (attempt_id,)).fetchone()
        if row is None:
            raise ValueError('登录尝试不存在')
        if row['consumed_at'] is not None:
            raise ValueError('登录挑战已被消费')
        if now >= row['expires_at']:
            raise ValueError('登录挑战已过期')
        approved = conn.execute(
            'SELECT * FROM approved_installations WHERE status=?', ('approved',)).fetchall()
        verified = None
        for installation in approved:
            try:
                identity = proof_verifier.verify_business_login_proof(
                    proof_json, _attempt_json(row), installation['installation_id'], now,
                    installation['spki_der'])
            except Exception:
                continue
            state = conn.execute(
                'SELECT status FROM installation_state WHERE installation_id=? '
                'ORDER BY version DESC LIMIT 1', (identity,)).fetchone()
            if state is not None and state['status'] != 'approved':
                raise ValueError('安装已被撤销或限制')
            verified = identity
            break
        if verified is None:
            raise ValueError('安装证明无效或该安装未获批准')
        sid = secrets.token_urlsafe(32)
        changed = conn.execute(
            'UPDATE login_attempts SET consumed_at=?, session_id=? '
            'WHERE attempt_id=? AND consumed_at IS NULL', (now, sid, attempt_id))
        if changed.rowcount != 1:
            raise ValueError('登录挑战已被并发消费')
        conn.execute(
            'INSERT INTO sessions (sid, user_id, installation_id, created_at) VALUES (?, ?, ?, ?)',
            (sid, row['user_id'], verified, now))
        conn.execute('COMMIT')
        return sid
    except Exception:
        conn.execute('ROLLBACK')
        raise


def apply_revocation(conn, *, project: str, environment: str, installation_id: str,
                     version: int, action: str, idempotency_key: str,
                     event: dict, source: str = 'gateway:test') -> dict:
    """撤销/限制/恢复的版本化、幂等、事务内状态更新。"""
    if action not in ('revoke', 'restrict', 'restore'):
        raise ValueError('未知撤销动作')
    if type(version) is not int or version <= 0:
        raise ValueError('版本无效')
    digest = hashlib.sha256(json.dumps(event, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    conn.execute('BEGIN IMMEDIATE')
    try:
        previous = conn.execute(
            'SELECT * FROM revocation_events WHERE source=? AND project=? AND environment=? '
            'AND idempotency_key=?', (source, project, environment, idempotency_key)).fetchone()
        if previous is not None:
            if previous['event_sha256'] != digest:
                raise ValueError('同一幂等键对应不同事件')
            state = conn.execute(
                'SELECT version FROM installation_state WHERE project=? AND environment=? '
                'AND installation_id=?', (project, environment, installation_id)).fetchone()
            conn.execute('COMMIT')
            return {'confirmed': True, 'version': state['version'] if state else previous['version']}
        state = conn.execute(
            'SELECT * FROM installation_state WHERE project=? AND environment=? AND installation_id=?',
            (project, environment, installation_id)).fetchone()
        if state is not None:
            if version < state['version']:
                raise ValueError('旧版本不能覆盖新版本')
            if version == state['version']:
                if state['event_sha256'] != digest:
                    raise ValueError('同版本内容冲突')
                conn.execute('COMMIT')
                return {'confirmed': True, 'version': state['version']}
        status = 'revoked' if action == 'revoke' else 'restricted' if action == 'restrict' else 'approved'
        conn.execute(
            'INSERT INTO installation_state (project, environment, installation_id, version, status, event_sha256) '
            'VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(project, environment, installation_id) DO UPDATE SET '
            'version=excluded.version, status=excluded.status, event_sha256=excluded.event_sha256',
            (project, environment, installation_id, version, status, digest))
        if action in ('revoke', 'restrict'):
            conn.execute('UPDATE sessions SET revoked_at=COALESCE(revoked_at, ?) WHERE installation_id=?',
                         (int(time.time()), installation_id))
        conn.execute(
            'INSERT INTO revocation_events (source, project, environment, idempotency_key, installation_id, '
            'version, action, event_sha256) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            (source, project, environment, idempotency_key, installation_id, version, action, digest))
        conn.execute('COMMIT')
        return {'confirmed': True, 'version': version}
    except Exception:
        conn.execute('ROLLBACK')
        raise


def session_allowed(conn, sid: str) -> bool:
    row = conn.execute('SELECT revoked_at FROM sessions WHERE sid=?', (sid,)).fetchone()
    return row is not None and row['revoked_at'] is None
