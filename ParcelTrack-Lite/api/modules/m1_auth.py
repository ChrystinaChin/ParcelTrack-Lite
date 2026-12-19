
"""Member 1: authentication, MFA and user management."""
"""Member 1: authentication, self-registration, user management."""
import base64
import hashlib
import hmac
import io
import secrets
import sqlite3
import time

import pyotp
import qrcode

from argon2.exceptions import VerificationError, VerifyMismatchError
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field

from api.core import (
    DUMMY_PASSWORD_HASH, PH, audit, bad, client_ip, current_user,
    db, decrypt_mfa_secret, encrypt_mfa_secret, issue_token,
    role_guard, text_value, throttle, token_hash, utc_now,
    valid_email, valid_password
)

router = APIRouter(prefix='/auth', tags=['M1: Authentication and Users'])


class UserRegistration(BaseModel):
    model_config = ConfigDict(extra='forbid')
    name: str
    email: str
    password: str


class Login(BaseModel):
    model_config = ConfigDict(extra='forbid')
    email: str
    password: str


class PasswordChange(BaseModel):
    model_config = ConfigDict(extra='forbid')
    current_password: str
    new_password: str


class OTPVerification(BaseModel):
    model_config = ConfigDict(extra='forbid')
    otp: str = Field(pattern=r'^[0-9]{6}$')


class MFASetupVerification(BaseModel):
    model_config = ConfigDict(extra='forbid')
    otp: str = Field(pattern=r'^[0-9]{6}$')


class MFADisable(BaseModel):
    model_config = ConfigDict(extra='forbid')
    current_password: str
    otp: str = Field(pattern=r'^[0-9]{6}$')


def _ensure_mfa_counter_column(conn):
    columns = {
        row['name'] for row in conn.execute(
            'PRAGMA table_info(mfa_credentials)'
        ).fetchall()
    }
    if 'last_used_counter' not in columns:
        conn.execute(
            'ALTER TABLE mfa_credentials '
            'ADD COLUMN last_used_counter INTEGER NOT NULL DEFAULT 0'
        )
        conn.commit()


def _match_totp_counter(secret: str, otp: str, last_counter: int = 0):
    totp = pyotp.TOTP(secret)
    current = int(time.time()) // totp.interval

    for counter in (current - 1, current, current + 1):
        if counter > last_counter and totp.verify(
            otp, for_time=counter * totp.interval
        ):
            return counter

    return None


def _create_mfa_challenge(conn, user_id: int) -> str:
    challenge = secrets.token_urlsafe(32)
    now = int(time.time())

    with conn:
        conn.execute(
            'DELETE FROM mfa_challenges WHERE expires_at <= ?',
            (now,)
        )
        conn.execute(
            '''INSERT INTO mfa_challenges
               (challenge_hash,user_id,purpose,expires_at,attempts)
               VALUES(?,?,?,?,0)''',
            (token_hash(challenge), user_id, 'login', now + 300)
        )

    return challenge


def create_user(conn, payload: UserRegistration, role: str) -> int:
    name = text_value(payload.name, 'Name', 2, 100)
    email = valid_email(payload.email)
    password = valid_password(payload.password)

    try:
        with conn:
            cur = conn.execute(
                '''INSERT INTO users(name,email,password_hash,role,created_at)
                   VALUES(?,?,?,?,?)''',
                (name, email, PH.hash(password), role, utc_now())
            )
            audit(conn, 'user_created', None, cur.lastrowid)
        return cur.lastrowid
    except sqlite3.IntegrityError:
        bad('Unable to create account with these details.', 409)


@router.post('/register', status_code=201)
def register(payload: UserRegistration, request: Request, conn=Depends(db)):
    throttle(conn, 'registration', client_ip(request), 5, 3600)
    return {
        'user_id': create_user(conn, payload, 'seller'),
        'message': 'Account created.'
    }


@router.post('/login')
def login(payload: Login, request: Request, conn=Depends(db)):
    ip = client_ip(request)
    throttle(conn, 'login-ip', ip, 20, 900)

    email = valid_email(payload.email)
    throttle(conn, 'login-email', email, 10, 900)

    password = payload.password
    if not isinstance(password, str) or len(password) > 128:
        bad('Incorrect email or password.', 401)

    row = conn.execute(
        'SELECT * FROM users WHERE email=?', (email,)
    ).fetchone()

    try:
        verified = PH.verify(
            row['password_hash'] if row else DUMMY_PASSWORD_HASH,
            password
        )
    except (VerifyMismatchError, VerificationError):
        verified = False

    now = int(time.time())

    if (
        not row or not row['is_active']
        or row['locked_until'] > now or not verified
    ):
        with conn:
            if row and row['is_active'] and row['locked_until'] <= now:
                failed = (
                    0 if row['locked_until'] and row['locked_until'] <= now
                    else row['failed_attempts']
                ) + 1
                locked_until = now + 900 if failed >= 5 else 0
                conn.execute(
                    'UPDATE users SET failed_attempts=?,locked_until=? WHERE id=?',
                    (failed, locked_until, row['id'])
                )
            audit(conn, 'login_failed', row['id'] if row else None)

        bad('Incorrect email or password.', 401)

    _ensure_mfa_counter_column(conn)

    mfa = conn.execute(
        'SELECT enabled FROM mfa_credentials WHERE user_id=?',
        (row['id'],)
    ).fetchone()

    if mfa and mfa['enabled']:
        challenge = _create_mfa_challenge(conn, row['id'])
        audit(conn, 'mfa_login_challenge_created', row['id'])
        return {
            'mfa_required': True,
            'challenge': challenge,
            'message': 'Enter your authenticator code.'
        }

    with conn:
        conn.execute(
            'UPDATE users SET failed_attempts=0,locked_until=0 WHERE id=?',
            (row['id'],)
        )
        token = issue_token(conn, row['id'])
        audit(conn, 'login_success', row['id'])

    return {
        'token': token,
        'user': {
            'id': row['id'],
            'name': row['name'],
            'role': row['role'],
            'email': row['email']
        }
    }


@router.post('/login/verify-otp')
def verify_login_otp(
    payload: OTPVerification,
    request: Request,
    challenge: str,
    conn=Depends(db)
):
    throttle(conn, 'mfa-login-ip', client_ip(request), 10, 900)
    _ensure_mfa_counter_column(conn)

    challenge_digest = token_hash(challenge)
    now = int(time.time())

    record = conn.execute(
        '''SELECT c.user_id,c.expires_at,c.attempts,
                  u.name,u.email,u.role,u.is_active,
                  m.secret_encrypted,m.last_used_counter,m.enabled
           FROM mfa_challenges c
           JOIN users u ON u.id=c.user_id
           JOIN mfa_credentials m ON m.user_id=c.user_id
           WHERE c.challenge_hash=? AND c.purpose='login' ''',
        (challenge_digest,)
    ).fetchone()

    if (
        not record or record['expires_at'] <= now
        or record['attempts'] >= 5 or not record['is_active']
        or not record['enabled']
    ):
        bad('Invalid or expired MFA challenge.', 401)

    try:
        secret = decrypt_mfa_secret(record['secret_encrypted'])
    except (ValueError, RuntimeError):
        bad('MFA service unavailable.', 503)

    counter = _match_totp_counter(
        secret, payload.otp, record['last_used_counter']
    )

    if counter is None:
        with conn:
            conn.execute(
                'UPDATE mfa_challenges SET attempts=attempts+1 '
                'WHERE challenge_hash=?',
                (challenge_digest,)
            )
            audit(conn, 'mfa_login_failed', record['user_id'])
        bad('Invalid or expired MFA challenge.', 401)

    with conn:
        conn.execute(
            'DELETE FROM mfa_challenges WHERE challenge_hash=?',
            (challenge_digest,)
        )
        conn.execute(
            'UPDATE mfa_credentials SET last_used_counter=? WHERE user_id=?',
            (counter, record['user_id'])
        )
        conn.execute(
            'UPDATE users SET failed_attempts=0,locked_until=0 WHERE id=?',
            (record['user_id'],)
        )
        token = issue_token(conn, record['user_id'])
        audit(conn, 'mfa_login_success', record['user_id'])

    return {
        'token': token,
        'user': {
            'id': record['user_id'],
            'name': record['name'],
            'role': record['role'],
            'email': record['email']
        }
    }


@router.post('/mfa/setup')
def setup_mfa(user=Depends(current_user), conn=Depends(db)):
    _ensure_mfa_counter_column(conn)

    existing = conn.execute(
        'SELECT enabled FROM mfa_credentials WHERE user_id=?',
        (user['id'],)
    ).fetchone()

    if existing and existing['enabled']:
        bad('MFA is already enabled.', 409)

    secret = pyotp.random_base32()
    uri = pyotp.TOTP(secret).provisioning_uri(
        name=user['email'],
        issuer_name='ParcelTrack Lite'
    )

    qr = qrcode.make(uri)
    buffer = io.BytesIO()
    qr.save(buffer, format='PNG')
    qr_image = base64.b64encode(buffer.getvalue()).decode('ascii')

    with conn:
        conn.execute(
            '''INSERT INTO mfa_credentials
               (user_id,pending_secret_encrypted,enabled,created_at)
               VALUES(?,?,0,?)
               ON CONFLICT(user_id) DO UPDATE SET
               pending_secret_encrypted=excluded.pending_secret_encrypted,
               created_at=excluded.created_at''',
            (user['id'], encrypt_mfa_secret(secret), utc_now())
        )
        audit(conn, 'mfa_setup_started', user['id'])

    return {
        'secret': secret,
        'qr_code': 'data:image/png;base64,' + qr_image,
        'message': 'Scan the QR code and verify your authenticator code.'
    }


@router.post('/mfa/enable')
def enable_mfa(
    payload: MFASetupVerification,
    user=Depends(current_user),
    conn=Depends(db)
):
    _ensure_mfa_counter_column(conn)

    record = conn.execute(
        'SELECT pending_secret_encrypted,enabled FROM mfa_credentials '
        'WHERE user_id=?',
        (user['id'],)
    ).fetchone()

    if not record or not record['pending_secret_encrypted']:
        bad('Please set up MFA first.', 400)

    if record['enabled']:
        bad('MFA is already enabled.', 409)

    try:
        secret = decrypt_mfa_secret(record['pending_secret_encrypted'])
    except (ValueError, RuntimeError):
        bad('MFA service unavailable.', 503)

    counter = _match_totp_counter(secret, payload.otp)

    if counter is None:
        bad('Invalid authenticator code.', 400)

    with conn:
        conn.execute(
            '''UPDATE mfa_credentials
               SET secret_encrypted=?,pending_secret_encrypted=NULL,
                   enabled=1,last_used_counter=?
               WHERE user_id=?''',
            (encrypt_mfa_secret(secret), counter, user['id'])
        )
        audit(conn, 'mfa_enabled', user['id'])

    return {'message': 'MFA enabled successfully.'}


@router.post('/mfa/disable')
def disable_mfa(
    payload: MFADisable,
    user=Depends(current_user),
    conn=Depends(db)
):
    _ensure_mfa_counter_column(conn)

    record = conn.execute(
        'SELECT password_hash FROM users WHERE id=?',
        (user['id'],)
    ).fetchone()

    try:
        password_ok = PH.verify(
            record['password_hash'], payload.current_password
        )
    except (VerificationError, VerifyMismatchError):
        password_ok = False

    if not password_ok:
        bad('Current password is incorrect.', 400)

    mfa = conn.execute(
        'SELECT secret_encrypted,enabled,last_used_counter '
        'FROM mfa_credentials WHERE user_id=?',
        (user['id'],)
    ).fetchone()

    if not mfa or not mfa['enabled']:
        bad('MFA is not enabled.', 400)

    try:
        secret = decrypt_mfa_secret(mfa['secret_encrypted'])
    except (ValueError, RuntimeError):
        bad('MFA service unavailable.', 503)

    counter = _match_totp_counter(
        secret, payload.otp, mfa['last_used_counter']
    )

    if counter is None:
        bad('Invalid authenticator code.', 400)

    with conn:
        conn.execute(
            '''UPDATE mfa_credentials
               SET secret_encrypted=NULL,pending_secret_encrypted=NULL,
                   enabled=0,last_used_counter=?
               WHERE user_id=?''',
            (counter, user['id'])
        )
        conn.execute(
            'DELETE FROM mfa_challenges WHERE user_id=?',
            (user['id'],)
        )
        audit(conn, 'mfa_disabled', user['id'])

    return {'message': 'MFA disabled successfully.'}


@router.get('/me')
def me(user=Depends(current_user)):
    return {'user': {k: user[k] for k in ('id', 'name', 'role', 'email')}}


@router.post('/logout')
def logout(request: Request, user=Depends(current_user), conn=Depends(db)):
    token = request.headers['Authorization'][7:]

    with conn:
        conn.execute(
            'DELETE FROM sessions WHERE token_hash=?',
            (token_hash(token),)
        )
        audit(conn, 'logout', user['id'])

    return {'message': 'Logged out.'}


@router.post('/change-password')
def change_password(
    payload: PasswordChange,
    user=Depends(current_user),
    conn=Depends(db)
):
    new = valid_password(payload.new_password)
    row = conn.execute(
        'SELECT password_hash FROM users WHERE id=?',
        (user['id'],)
    ).fetchone()

    try:
        ok = PH.verify(row['password_hash'], payload.current_password)
    except (VerificationError, VerifyMismatchError):
        ok = False

    if not ok:
        bad('Current password is incorrect.', 400)

    if new == payload.current_password:
        bad('New password must be different.', 400)

    with conn:
        conn.execute(
            'UPDATE users SET password_hash=? WHERE id=?',
            (PH.hash(new), user['id'])
        )
        conn.execute('DELETE FROM sessions WHERE user_id=?', (user['id'],))
        conn.execute(
            'DELETE FROM mfa_challenges WHERE user_id=?',
            (user['id'],)
        )
        audit(conn, 'password_changed', user['id'])

    return {'message': 'Password updated. Please sign in again.'}


@router.get('/riders')
def riders(user=Depends(role_guard('admin')), conn=Depends(db)):
    records = conn.execute(
        'SELECT id,name,email,is_active FROM users '
        'WHERE role=? ORDER BY id DESC',
        ('rider',)
    ).fetchall()

    return {'riders': [dict(row) for row in records]}


@router.post('/riders', status_code=201)
def create_rider(
    payload: UserRegistration,
    user=Depends(role_guard('admin')),
    conn=Depends(db)
):
    rid = create_user(conn, payload, 'rider')

    with conn:
        audit(conn, 'rider_created_by_admin', user['id'], rid)

    return {'user_id': rid, 'message': 'Rider account created.'}


@router.post('/riders/{rider_id}/disable')
def disable_rider(
    rider_id: int,
    user=Depends(role_guard('admin')),
    conn=Depends(db)
):
    with conn:
        cur = conn.execute(
            'UPDATE users SET is_active=0 WHERE id=? AND role=? AND is_active=1',
            (rider_id, 'rider')
        )

        if cur.rowcount == 0:
            bad('Rider not found or already disabled.', 404)

        conn.execute('DELETE FROM sessions WHERE user_id=?', (rider_id,))
        conn.execute('DELETE FROM mfa_challenges WHERE user_id=?', (rider_id,))
        audit(conn, 'rider_disabled', user['id'], rider_id)

    return {'message': 'Rider account disabled.'}
