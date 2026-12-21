import os, sqlite3
from pathlib import Path
DB_PATH = os.environ.get('SECURESHIELD_DB', str(Path(__file__).resolve().parent.parent / 'instance' / 'secureshield.db'))
def connect():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    c=sqlite3.connect(DB_PATH,timeout=15); c.row_factory=sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON'); c.execute('PRAGMA journal_mode=WAL')
    return c
def init_db():
    with connect() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY, sender_id INTEGER NOT NULL REFERENCES users(id), recipient_id INTEGER NOT NULL REFERENCES users(id), nonce BLOB NOT NULL, ciphertext BLOB NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE(sender_id,id));
        CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), recipient_id INTEGER NOT NULL REFERENCES users(id), filename TEXT NOT NULL, nonce BLOB NOT NULL, ciphertext BLOB NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, event TEXT NOT NULL, detail TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS login_attempts(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, ip TEXT NOT NULL, attempted_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, signing_public_key TEXT NOT NULL, dh_public_key TEXT NOT NULL, bundle_signature TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, revoked_at TEXT);
        CREATE TABLE IF NOT EXISTS e2ee_messages(id TEXT NOT NULL, sender_id INTEGER NOT NULL REFERENCES users(id), recipient_id INTEGER NOT NULL REFERENCES users(id), sender_device_id TEXT NOT NULL REFERENCES devices(id), recipient_device_id TEXT NOT NULL REFERENCES devices(id), envelope TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(id,recipient_device_id));
        CREATE TABLE IF NOT EXISTS e2ee_files(id TEXT NOT NULL, sender_id INTEGER NOT NULL REFERENCES users(id), recipient_id INTEGER NOT NULL REFERENCES users(id), sender_device_id TEXT NOT NULL REFERENCES devices(id), recipient_device_id TEXT NOT NULL REFERENCES devices(id), filename TEXT NOT NULL, envelope TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(id,recipient_device_id));
        ''')
        # Backward-compatible schema migrations for existing installations.
        user_cols={r['name'] for r in c.execute('PRAGMA table_info(users)')}
        for name,ddl in [('mfa_secret','TEXT'),('mfa_pending_secret','TEXT'),('mfa_enabled','INTEGER NOT NULL DEFAULT 0')]:
            if name not in user_cols: c.execute(f'ALTER TABLE users ADD COLUMN {name} {ddl}')
        device_cols={r['name'] for r in c.execute('PRAGMA table_info(devices)')}
        if 'bundle_signature' not in device_cols: c.execute("ALTER TABLE devices ADD COLUMN bundle_signature TEXT NOT NULL DEFAULT ''")
        session_cols={r['name'] for r in c.execute('PRAGMA table_info(sessions)')}
        for name,ddl in [('device_name',"TEXT NOT NULL DEFAULT 'Unknown device'"),('created_at','TEXT')]:
            if name not in session_cols: c.execute(f'ALTER TABLE sessions ADD COLUMN {name} {ddl}')
        if 'device_id' not in session_cols: c.execute('ALTER TABLE sessions ADD COLUMN device_id TEXT')
        c.execute("UPDATE sessions SET created_at=COALESCE(created_at, CURRENT_TIMESTAMP)")
