"""SecureShield hardened WSGI application. Server-mediated encryption; NOT E2EE."""
import os, json, hashlib, hmac, secrets, uuid, mimetypes, base64, struct, time, re
from datetime import datetime, timedelta, timezone
from urllib.parse import quote
from io import BytesIO
import qrcode
import qrcode.image.svg
from pathlib import Path
from argon2 import PasswordHasher, exceptions as argon_exc
from . import db
from .crypto import derive_keys, encrypt, decrypt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MAX_BODY = int(os.environ.get('MAX_BODY_BYTES', 20 * 1024 * 1024))
APP_ENV = os.environ.get('SECURESHIELD_ENV', 'development').lower()
MASTER = os.environ.get('SECURESHIELD_MASTER_KEY')
if MASTER:
    try: MASTER_KEY = base64.urlsafe_b64decode(MASTER + '=' * (-len(MASTER) % 4))
    except Exception: MASTER_KEY = b''
else:
    MASTER_KEY = b''
if len(MASTER_KEY) != 32:
    if APP_ENV == 'production':
        raise RuntimeError('SECURESHIELD_MASTER_KEY must be a valid base64-encoded 32-byte key in production')
    key_path = Path(os.environ.get('SECURESHIELD_DEV_KEY_FILE', str(Path(__file__).resolve().parent.parent / 'instance' / 'dev-master.key')))
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        MASTER_KEY = key_path.read_bytes()
    else:
        MASTER_KEY = secrets.token_bytes(32)
        fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as f: f.write(MASTER_KEY)
    if len(MASTER_KEY) != 32: raise RuntimeError('Invalid development master key file')
ENC_KEY, MAC_KEY = derive_keys(MASTER_KEY)
PH = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)


TOTP_PERIOD = 120  # User-requested 2-minute authenticator time step

def _strong_password(password):
    return (isinstance(password, str) and 12 <= len(password) <= 256 and
            re.search(r'[A-Z]', password) and re.search(r'[a-z]', password) and
            re.search(r'\d', password) and re.search(r'[^A-Za-z0-9\s]', password) and
            not re.search(r'\s', password))

def _totp(secret, counter=None):
    counter = int(time.time() // TOTP_PERIOD) if counter is None else counter
    key = base64.b32decode(secret + '=' * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
    offset = digest[-1] & 15
    value = struct.unpack('>I', digest[offset:offset+4])[0] & 0x7fffffff
    return str(value % 1000000).zfill(6)

def _verify_totp(secret, code):
    if not re.fullmatch(r'\d{6}', str(code or '')): return False
    now = int(time.time() // TOTP_PERIOD)
    # Strict current-window validation keeps the configured validity at 120 seconds.
    return hmac.compare_digest(_totp(secret, now), str(code))

def response(start, status, payload, headers=None):
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    hs = [('Content-Type', 'application/json; charset=utf-8'), ('Content-Length', str(len(raw))), ('Cache-Control', 'no-store'), ('X-Content-Type-Options','nosniff'), ('X-Frame-Options','DENY'), ('Referrer-Policy','no-referrer'), ('Permissions-Policy','camera=(), microphone=(), geolocation=()'), ('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'")]
    if headers: hs += headers
    start(status, hs); return [raw]

def audit(uid, event, detail=''):
    with db.connect() as c: c.execute('INSERT INTO audit(user_id,event,detail) VALUES(?,?,?)',(uid,event,detail[:250]))

def body_json(environ):
    n = int(environ.get('CONTENT_LENGTH') or 0)
    if n < 0 or n > MAX_BODY: raise ValueError('Request too large')
    raw = environ['wsgi.input'].read(n)
    return json.loads(raw or b'{}')

def _rate_limited(username, ip):
    now = time.time()
    with db.connect() as c:
        c.execute('DELETE FROM login_attempts WHERE attempted_at < ?', (now-900,))
        row = c.execute('SELECT COUNT(*) n FROM login_attempts WHERE username=? AND ip=? AND attempted_at>?',(username,ip,now-900)).fetchone()
        return row['n'] >= 8

def _record_login(username, ip):
    with db.connect() as c: c.execute('INSERT INTO login_attempts(username,ip,attempted_at) VALUES(?,?,?)',(username,ip,time.time()))

def current_user(environ):
    auth = environ.get('HTTP_AUTHORIZATION',''); token = auth[7:] if auth.startswith('Bearer ') else ''
    if not token: return None
    th = hashlib.sha256(token.encode()).hexdigest()
    with db.connect() as c:
        return c.execute('SELECT u.id,u.username,s.device_name,s.token_hash,s.device_id FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?',(th,datetime.now(timezone.utc).isoformat())).fetchone()

def app(environ, start_response):
    method, path = environ['REQUEST_METHOD'], environ.get('PATH_INFO','/')
    try:
        if path == '/health' and method == 'GET': return response(start_response,'200 OK',{'status':'ok','service':'SecureShield','security_mode':'server-mediated-encryption'})
        if path == '/' and method == 'GET':
            with open(os.path.join(os.path.dirname(__file__),'..','templates','index.html'),'rb') as f: raw=f.read()
            return response(start_response,'200 OK',raw,[('Content-Type','text/html; charset=utf-8')])
        if path.startswith('/static/') and method == 'GET':
            name=os.path.basename(path); fp=os.path.join(os.path.dirname(__file__),'..','static',name)
            if not os.path.isfile(fp): return response(start_response,'404 Not Found',{'error':'Not found'})
            with open(fp,'rb') as f: raw=f.read()
            return response(start_response,'200 OK',raw,[('Content-Type',mimetypes.guess_type(fp)[0] or 'application/octet-stream')])
        if path == '/api/register' and method == 'POST':
            d=body_json(environ); username=str(d.get('username','')).strip().lower(); password=str(d.get('password',''))
            if len(username)<3 or len(username)>32 or not username.replace('_','').isalnum(): return response(start_response,'400 Bad Request',{'error':'Username must be 3-32 characters and contain only letters, numbers or underscore'})
            if not _strong_password(password): return response(start_response,'400 Bad Request',{'error':'Password must be 12-256 characters and include uppercase, lowercase, a number and a special character.'})
            try:
                with db.connect() as c: c.execute('INSERT INTO users(username,password_hash) VALUES(?,?)',(username,PH.hash(password)))
            except Exception: return response(start_response,'409 Conflict',{'error':'Username unavailable'})
            return response(start_response,'201 Created',{'status':'registered'})
        if path == '/api/login' and method == 'POST':
            d=body_json(environ); username=str(d.get('username','')).lower(); password=str(d.get('password','')); ip=environ.get('REMOTE_ADDR','unknown')[:64]
            if _rate_limited(username,ip): return response(start_response,'429 Too Many Requests',{'error':'Too many login attempts. Try again in 15 minutes.'})
            with db.connect() as c: u=c.execute('SELECT * FROM users WHERE username=?',(username,)).fetchone()
            ok=False
            if u:
                stored=u['password_hash']
                if stored.startswith('$argon2'):
                    try: ok=PH.verify(stored,password)
                    except (argon_exc.VerifyMismatchError, argon_exc.InvalidHashError): ok=False
                else:
                    # One-time migration of existing PBKDF2-SHA256 hashes.
                    try:
                        old=bytes.fromhex(stored); ok=len(old)==48 and hmac.compare_digest(old[16:],hashlib.pbkdf2_hmac('sha256',password.encode(),old[:16],310000))
                        if ok:
                            with db.connect() as c: c.execute('UPDATE users SET password_hash=? WHERE id=?',(PH.hash(password),u['id']))
                    except Exception: ok=False
            if not ok:
                _record_login(username,ip); return response(start_response,'401 Unauthorized',{'error':'Invalid credentials'})
            if u['mfa_enabled']:
                if not _verify_totp(u['mfa_secret'],d.get('otp')):
                    _record_login(username,ip); return response(start_response,'401 Unauthorized',{'error':'Valid authenticator code required'})
            device=str(d.get('device_name') or 'Unknown device')[:80]
            token=secrets.token_urlsafe(32); th=hashlib.sha256(token.encode()).hexdigest(); exp=(datetime.now(timezone.utc)+timedelta(hours=12)).isoformat()
            with db.connect() as c: c.execute('INSERT INTO sessions(token_hash,user_id,expires_at,device_name,created_at) VALUES(?,?,?,?,?)',(th,u['id'],exp,device,datetime.now(timezone.utc).isoformat()))
            audit(u['id'],'login_success',device)
            return response(start_response,'200 OK',{'token':token,'username':username,'expires_at':exp,'mfa_enabled':bool(u['mfa_enabled'])})
        if path == '/api/logout' and method == 'POST':
            auth=environ.get('HTTP_AUTHORIZATION',''); token=auth[7:] if auth.startswith('Bearer ') else ''
            with db.connect() as c: c.execute('DELETE FROM sessions WHERE token_hash=?',(hashlib.sha256(token.encode()).hexdigest(),))
            return response(start_response,'200 OK',{'status':'logged_out'})
        if not (user:=current_user(environ)): return response(start_response,'401 Unauthorized',{'error':'Authentication required'})
        uid=user['id']
        if (path.startswith('/api/e2ee/messages') or path.startswith('/api/e2ee/files')):
            with db.connect() as c: mfa_row=c.execute('SELECT mfa_enabled FROM users WHERE id=?',(uid,)).fetchone()
            if not mfa_row or not mfa_row['mfa_enabled']:
                return response(start_response,'403 Forbidden',{'error':'MFA must be enabled before sending or accessing E2EE messages and files.'})
        if path in ('/api/messages','/api/files') or path.startswith('/api/files/'):
            if os.environ.get('SECURESHIELD_ENABLE_LEGACY_SERVER_ENCRYPTION','0') != '1':
                return response(start_response,'410 Gone',{'error':'Legacy server-decrypted messaging/files are disabled. Use the /api/e2ee endpoints.'})
        if path == '/api/mfa/setup' and method == 'POST':
            secret=base64.b32encode(secrets.token_bytes(20)).decode().rstrip('=')
            with db.connect() as c: c.execute('UPDATE users SET mfa_pending_secret=? WHERE id=?',(secret,uid))
            uri=f'otpauth://totp/SecureShield:{quote(user["username"])}?secret={secret}&issuer=SecureShield&digits=6&period={TOTP_PERIOD}'
            qr=qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=6, border=3)
            buf=BytesIO(); qr.save(buf); qr_data='data:image/svg+xml;base64,'+base64.b64encode(buf.getvalue()).decode('ascii')
            return response(start_response,'200 OK',{'qr_data_url':qr_data,'otpauth_uri':uri,'period_seconds':TOTP_PERIOD,'instruction':'Scan this QR code in an authenticator app that supports a 120-second TOTP period, then enter the 6-digit code.'})
        if path == '/api/mfa/enable' and method == 'POST':
            d=body_json(environ)
            with db.connect() as c: row=c.execute('SELECT mfa_pending_secret FROM users WHERE id=?',(uid,)).fetchone()
            if not row or not row['mfa_pending_secret'] or not _verify_totp(row['mfa_pending_secret'],d.get('otp')): return response(start_response,'400 Bad Request',{'error':'Invalid code or MFA setup not started'})
            with db.connect() as c: c.execute('UPDATE users SET mfa_secret=mfa_pending_secret,mfa_pending_secret=NULL,mfa_enabled=1 WHERE id=?',(uid,))
            audit(uid,'mfa_enabled'); return response(start_response,'200 OK',{'status':'mfa_enabled'})
        if path == '/api/mfa/status' and method == 'GET':
            with db.connect() as c: r=c.execute('SELECT mfa_enabled FROM users WHERE id=?',(uid,)).fetchone()
            return response(start_response,'200 OK',{'enabled':bool(r['mfa_enabled'])})
        if path == '/api/sessions' and method == 'GET':
            with db.connect() as c: rows=c.execute('SELECT token_hash,device_name,created_at,expires_at FROM sessions WHERE user_id=? ORDER BY created_at DESC',(uid,)).fetchall()
            return response(start_response,'200 OK',[{'session_id':r['token_hash'][:12],'device_name':r['device_name'],'created_at':r['created_at'],'expires_at':r['expires_at'],'current':r['token_hash']==user['token_hash']} for r in rows])
        if path == '/api/sessions/revoke-others' and method == 'POST':
            with db.connect() as c: c.execute('DELETE FROM sessions WHERE user_id=? AND token_hash<>?',(uid,user['token_hash']))
            audit(uid,'other_sessions_revoked'); return response(start_response,'200 OK',{'status':'other_sessions_revoked'})
        if path == '/api/sessions/revoke-all' and method == 'POST':
            with db.connect() as c: c.execute('DELETE FROM sessions WHERE user_id=?',(uid,))
            audit(uid,'all_sessions_revoked'); return response(start_response,'200 OK',{'status':'all_sessions_revoked'})
        if path == '/api/users' and method == 'GET':
            with db.connect() as c: rows=c.execute('SELECT id,username FROM users WHERE id<>? ORDER BY username',(uid,)).fetchall()
            return response(start_response,'200 OK',[dict(x) for x in rows])
        # E2EE device registry. Private keys are generated and retained only by the browser.
        if path == '/api/e2ee/devices/register' and method == 'POST':
            d=body_json(environ); did=str(d.get('device_id','')); name=str(d.get('name') or 'Unnamed device')[:80]
            signing=str(d.get('signing_public_key','')); dh=str(d.get('dh_public_key','')); bundle_sig=str(d.get('bundle_signature',''))
            try:
                if not re.fullmatch(r'[0-9a-fA-F-]{36}',did): raise ValueError()
                if len(base64.urlsafe_b64decode(signing+'='*(-len(signing)%4))) != 32: raise ValueError()
                if len(base64.urlsafe_b64decode(dh+'='*(-len(dh)%4))) != 32: raise ValueError()
                bundle={'deviceId':did,'signingPublicKey':signing,'dhPublicKey':dh}
                Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(signing+'='*(-len(signing)%4))).verify(base64.urlsafe_b64decode(bundle_sig+'='*(-len(bundle_sig)%4)),json.dumps(bundle,sort_keys=True,separators=(',',':')).encode())
            except Exception: return response(start_response,'400 Bad Request',{'error':'Invalid device identity or public key'})
            with db.connect() as c:
                old=c.execute('SELECT user_id,revoked_at FROM devices WHERE id=?',(did,)).fetchone()
                if old and old['user_id'] != uid: return response(start_response,'409 Conflict',{'error':'Device ID already belongs to another account'})
                if old and old['revoked_at']: return response(start_response,'403 Forbidden',{'error':'Revoked device IDs cannot be reactivated'})
                c.execute('INSERT INTO devices(id,user_id,name,signing_public_key,dh_public_key,bundle_signature) VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,signing_public_key=excluded.signing_public_key,dh_public_key=excluded.dh_public_key,bundle_signature=excluded.bundle_signature',(did,uid,name,signing,dh,bundle_sig))
                c.execute('UPDATE sessions SET device_id=? WHERE token_hash=?',(did,user['token_hash']))
            audit(uid,'e2ee_device_registered',did)
            return response(start_response,'201 Created',{'device_id':did,'status':'registered','fingerprint':hashlib.sha256(base64.urlsafe_b64decode(signing+'='*(-len(signing)%4))).hexdigest()[:32]})
        if path == '/api/e2ee/devices' and method == 'GET':
            target=int(environ.get('QUERY_STRING','').split('user_id=')[-1].split('&')[0]) if 'user_id=' in environ.get('QUERY_STRING','') else uid
            with db.connect() as c:
                if target != uid and not c.execute('SELECT 1 FROM users WHERE id=?',(target,)).fetchone(): return response(start_response,'404 Not Found',{'error':'User not found'})
                rows=c.execute('SELECT id,name,signing_public_key,dh_public_key,bundle_signature,created_at FROM devices WHERE user_id=? AND revoked_at IS NULL ORDER BY created_at',(target,)).fetchall()
            return response(start_response,'200 OK',[dict(r) for r in rows])
        if path.startswith('/api/e2ee/devices/') and path.endswith('/revoke') and method == 'POST':
            did=path.split('/')[-2]
            with db.connect() as c:
                r=c.execute('SELECT user_id FROM devices WHERE id=?',(did,)).fetchone()
                if not r or r['user_id'] != uid: return response(start_response,'404 Not Found',{'error':'Device not found'})
                c.execute('UPDATE devices SET revoked_at=CURRENT_TIMESTAMP WHERE id=?',(did,))
                c.execute('DELETE FROM sessions WHERE device_id=?',(did,))
            audit(uid,'e2ee_device_revoked',did)
            return response(start_response,'200 OK',{'status':'device_revoked'})
        if path == '/api/e2ee/messages' and method == 'POST':
            d=body_json(environ); mid=str(d.get('id') or uuid.uuid4()); recipient=int(d.get('recipient_id',0)); sender_did=str(d.get('sender_device_id','')); envelopes=d.get('envelopes')
            if not isinstance(envelopes,list) or not 1 <= len(envelopes) <= 20: return response(start_response,'400 Bad Request',{'error':'One or more device envelopes required'})
            with db.connect() as c:
                sd=c.execute('SELECT * FROM devices WHERE id=? AND user_id=? AND revoked_at IS NULL',(sender_did,uid)).fetchone()
                if not sd: return response(start_response,'403 Forbidden',{'error':'Register an active sender device first'})
                rd=c.execute('SELECT id FROM devices WHERE user_id=? AND revoked_at IS NULL',(recipient,)).fetchall()
                if not rd: return response(start_response,'409 Conflict',{'error':'Recipient has no registered active device'})
                allowed={x['id'] for x in rd}; seen=set()
                for env in envelopes:
                    if not isinstance(env,dict): return response(start_response,'400 Bad Request',{'error':'Invalid envelope'})
                    rdid=str(env.get('recipientDeviceId',''))
                    if rdid not in allowed or rdid in seen: return response(start_response,'400 Bad Request',{'error':'Envelope recipient device mismatch'})
                    seen.add(rdid)
                    core={k:v for k,v in env.items() if k!='signature'}
                    try:
                        Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(sd['signing_public_key']+'='*(-len(sd['signing_public_key'])%4))).verify(base64.urlsafe_b64decode(str(env['signature'])+'='*(-len(str(env['signature']))%4)),json.dumps(core,sort_keys=True,separators=(',',':')).encode())
                    except Exception: return response(start_response,'400 Bad Request',{'error':'Invalid sender device signature'})
                    if env.get('type') != 'message' or env.get('messageId') != mid or env.get('senderDeviceId') != sender_did: return response(start_response,'400 Bad Request',{'error':'Envelope metadata mismatch'})
                    if len(json.dumps(env)) > 150000: return response(start_response,'413 Payload Too Large',{'error':'Envelope too large'})
                    if c.execute('SELECT 1 FROM e2ee_messages WHERE id=? AND recipient_device_id=?',(mid,rdid)).fetchone(): return response(start_response,'409 Conflict',{'error':'Duplicate message ID rejected'})
                    c.execute('INSERT INTO e2ee_messages(id,sender_id,recipient_id,sender_device_id,recipient_device_id,envelope) VALUES(?,?,?,?,?,?)',(mid,uid,recipient,sender_did,rdid,json.dumps(env,separators=(',',':'))))
            audit(uid,'e2ee_message_sent',mid); return response(start_response,'201 Created',{'id':mid,'status':'ciphertext_stored','device_count':len(envelopes)})
        if path == '/api/e2ee/messages' and method == 'GET':
            with db.connect() as c:
                rows=c.execute('SELECT m.id,m.sender_id,m.sender_device_id,m.envelope,m.created_at,u.username sender,d.signing_public_key FROM e2ee_messages m JOIN users u ON u.id=m.sender_id JOIN devices d ON d.id=m.sender_device_id WHERE m.recipient_id=? AND m.recipient_device_id=? ORDER BY m.created_at DESC LIMIT 100',(uid,user['device_id'] or '')).fetchall()
            return response(start_response,'200 OK',[{'id':r['id'],'sender_id':r['sender_id'],'sender':r['sender'],'sender_device_id':r['sender_device_id'],'sender_signing_public_key':r['signing_public_key'],'envelope':json.loads(r['envelope']),'created_at':r['created_at']} for r in rows])
        if path == '/api/e2ee/files' and method == 'POST':
            d=body_json(environ); fid=str(d.get('id') or uuid.uuid4()); recipient=int(d.get('recipient_id',0)); filename=os.path.basename(str(d.get('filename') or 'encrypted.bin'))[:150]; sender_did=str(d.get('sender_device_id','')); envelopes=d.get('envelopes')
            if not isinstance(envelopes,list) or not 1 <= len(envelopes) <= 20: return response(start_response,'400 Bad Request',{'error':'File envelopes required'})
            with db.connect() as c:
                sd=c.execute('SELECT * FROM devices WHERE id=? AND user_id=? AND revoked_at IS NULL',(sender_did,uid)).fetchone()
                rd=c.execute('SELECT id FROM devices WHERE user_id=? AND revoked_at IS NULL',(recipient,)).fetchall()
                if not sd or not rd: return response(start_response,'409 Conflict',{'error':'Active sender and recipient devices required'})
                allowed={x['id'] for x in rd}; seen=set()
                for env in envelopes:
                    rdid=str(env.get('recipientDeviceId','')); core={k:v for k,v in env.items() if k!='signature'}
                    if rdid not in allowed or rdid in seen: return response(start_response,'400 Bad Request',{'error':'Invalid recipient device'})
                    seen.add(rdid)
                    try: Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(sd['signing_public_key']+'='*(-len(sd['signing_public_key'])%4))).verify(base64.urlsafe_b64decode(str(env['signature'])+'='*(-len(str(env['signature']))%4)),json.dumps(core,sort_keys=True,separators=(',',':')).encode())
                    except Exception: return response(start_response,'400 Bad Request',{'error':'Invalid sender signature'})
                    if env.get('type') != 'file' or env.get('messageId') != fid or env.get('senderDeviceId') != sender_did or len(json.dumps(env)) > 15*1024*1024: return response(start_response,'400 Bad Request',{'error':'Invalid or oversized file envelope'})
                    if c.execute('SELECT 1 FROM e2ee_files WHERE id=? AND recipient_device_id=?',(fid,rdid)).fetchone(): return response(start_response,'409 Conflict',{'error':'Duplicate file ID rejected'})
                    c.execute('INSERT INTO e2ee_files(id,sender_id,recipient_id,sender_device_id,recipient_device_id,filename,envelope) VALUES(?,?,?,?,?,?,?)',(fid,uid,recipient,sender_did,rdid,filename,json.dumps(env,separators=(',',':'))))
            audit(uid,'e2ee_file_sent',fid); return response(start_response,'201 Created',{'id':fid,'status':'ciphertext_stored'})
        if path == '/api/e2ee/files' and method == 'GET':
            with db.connect() as c: rows=c.execute('SELECT f.id,f.filename,f.sender_id,f.sender_device_id,f.envelope,f.created_at,u.username sender,d.signing_public_key FROM e2ee_files f JOIN users u ON u.id=f.sender_id JOIN devices d ON d.id=f.sender_device_id WHERE f.recipient_id=? AND f.recipient_device_id=? ORDER BY f.created_at DESC LIMIT 100',(uid,user['device_id'] or '')).fetchall()
            return response(start_response,'200 OK',[{'id':r['id'],'filename':r['filename'],'sender_id':r['sender_id'],'sender':r['sender'],'sender_device_id':r['sender_device_id'],'sender_signing_public_key':r['signing_public_key'],'envelope':json.loads(r['envelope']),'created_at':r['created_at']} for r in rows])
        if path == '/api/e2ee/files/' and method == 'GET':
            fid=environ.get('QUERY_STRING','').split('id=')[-1]
            with db.connect() as c: r=c.execute('SELECT envelope FROM e2ee_files WHERE id=? AND recipient_id=? AND recipient_device_id=?',(fid,uid,user['device_id'] or '')).fetchone()
            if not r: return response(start_response,'404 Not Found',{'error':'File not found'})
            return response(start_response,'200 OK',{'envelope':json.loads(r['envelope'])})
        if path == '/api/messages' and method == 'POST':
            d=body_json(environ); recipient=int(d.get('recipient_id',0)); msg=str(d.get('message',''))
            if not msg or len(msg.encode())>100000: return response(start_response,'400 Bad Request',{'error':'Message required; maximum 100 KB'})
            with db.connect() as c:
                if not c.execute('SELECT 1 FROM users WHERE id=?',(recipient,)).fetchone(): return response(start_response,'404 Not Found',{'error':'Recipient not found'})
            mid=str(uuid.uuid4()); aad=f'message:{mid}:{uid}:{recipient}'.encode(); nonce,ct=encrypt(msg.encode(),ENC_KEY,aad)
            with db.connect() as c: c.execute('INSERT INTO messages(id,sender_id,recipient_id,nonce,ciphertext) VALUES(?,?,?,?,?)',(mid,uid,recipient,nonce,ct))
            audit(uid,'message_sent',mid); return response(start_response,'201 Created',{'id':mid,'status':'encrypted_and_sent'})
        if path == '/api/messages' and method == 'GET':
            with db.connect() as c: rows=c.execute('SELECT m.*,u.username sender FROM messages m JOIN users u ON u.id=m.sender_id WHERE recipient_id=? ORDER BY created_at DESC LIMIT 100',(uid,)).fetchall()
            out=[]
            for r in rows:
                aad=f"message:{r['id']}:{r['sender_id']}:{r['recipient_id']}".encode()
                try: msg=decrypt(r['nonce'],r['ciphertext'],ENC_KEY,aad).decode()
                except Exception: msg='[Authentication failure: message rejected]'
                out.append({'id':r['id'],'sender':r['sender'],'message':msg,'created_at':r['created_at']})
            return response(start_response,'200 OK',out)
        if path == '/api/files' and method == 'POST':
            d=body_json(environ); recipient=int(d.get('recipient_id',0)); filename=os.path.basename(str(d.get('filename','file.bin')))[:150]; content=str(d.get('content_base64',''))
            raw=base64.b64decode(content,validate=True)
            if not raw or len(raw)>10*1024*1024: return response(start_response,'400 Bad Request',{'error':'File must be 1 byte to 10 MB'})
            with db.connect() as c:
                if not c.execute('SELECT 1 FROM users WHERE id=?',(recipient,)).fetchone(): return response(start_response,'404 Not Found',{'error':'Recipient not found'})
            fid=str(uuid.uuid4()); aad=f'file:{fid}:{uid}:{recipient}:{filename}'.encode(); nonce,ct=encrypt(raw,ENC_KEY,aad)
            with db.connect() as c: c.execute('INSERT INTO files(id,owner_id,recipient_id,filename,nonce,ciphertext) VALUES(?,?,?,?,?,?)',(fid,uid,recipient,filename,nonce,ct))
            audit(uid,'file_sent',fid); return response(start_response,'201 Created',{'id':fid,'filename':filename,'status':'encrypted_and_sent'})
        if path == '/api/files' and method == 'GET':
            with db.connect() as c: rows=c.execute('SELECT f.id,f.filename,f.created_at,u.username sender FROM files f JOIN users u ON u.id=f.owner_id WHERE f.recipient_id=? ORDER BY f.created_at DESC LIMIT 100',(uid,)).fetchall()
            return response(start_response,'200 OK',[dict(r) for r in rows])
        if path.startswith('/api/files/') and path.endswith('/download') and method == 'GET':
            fid=path.split('/')[-2]
            with db.connect() as c: r=c.execute('SELECT * FROM files WHERE id=? AND recipient_id=?',(fid,uid)).fetchone()
            if not r: return response(start_response,'404 Not Found',{'error':'File not found'})
            aad=f"file:{r['id']}:{r['owner_id']}:{r['recipient_id']}:{r['filename']}".encode()
            try: raw=decrypt(r['nonce'],r['ciphertext'],ENC_KEY,aad)
            except Exception: return response(start_response,'400 Bad Request',{'error':'File authentication failed'})
            return response(start_response,'200 OK',{'filename':r['filename'],'content_base64':base64.b64encode(raw).decode()})
        if path == '/api/security/hmac-demo' and method == 'POST':
            d=body_json(environ); text=str(d.get('text','')).encode(); tag=hmac.new(MAC_KEY,text,hashlib.sha256).hexdigest()
            return response(start_response,'200 OK',{'algorithm':'HMAC-SHA256','tag':tag,'note':'Demonstration only; not used instead of AEAD in normal messaging'})
        if path == '/api/audit' and method == 'GET':
            with db.connect() as c: rows=c.execute('SELECT event,detail,created_at FROM audit WHERE user_id=? ORDER BY id DESC LIMIT 100',(uid,)).fetchall()
            return response(start_response,'200 OK',[dict(r) for r in rows])
        return response(start_response,'404 Not Found',{'error':'Endpoint not found'})
    except (ValueError, json.JSONDecodeError) as e: return response(start_response,'400 Bad Request',{'error':str(e)})
    except Exception: return response(start_response,'500 Internal Server Error',{'error':'Internal server error'})

application=app
