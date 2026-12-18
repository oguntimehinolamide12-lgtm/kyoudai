"""Hash-chained append-only ledger. Single writer, commit-before-act.

Discipline (v2): ONE RLock (`Ledger.lock`) guards every connection use;
kernel shares that same lock object. Connection runs autocommit
(isolation_level=None) so per-statement durability needs no transaction
coordination across threads; multi-statement atomicity is provided by
holding the lock (append does SELECT-prev + INSERT inside the lock, and
the hash chain makes any interleaving detectable at verify time).
Schema v1 is immutable once written.

Keyed chain (v2 entries): from a persisted cutover seq, entry hashes
are HMAC-SHA256 under a ledger key (env KYOUDAI_LEDGER_KEY, else
<db>.key 0600 beside the DB) instead of plain SHA-256. A DB-only
tamperer who rechains with SHA-256 no longer passes verify(); they
would also need the key file. Legacy entries before the cutover keep
plain SHA-256 verification so history stays checkable. Honest limit:
an attacker with read access to BOTH the DB and the key file (same
user) can still forge — the backup-anchored head in the vault remains
the external anchor.
"""
import hashlib
import hmac
import os
import sqlite3
import threading
import time

from .protocol import canonical, sha256_hex

GENESIS_PREV = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS ledger_entries (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL UNIQUE,
  task_id TEXT,
  step_id TEXT,
  kind TEXT NOT NULL,
  actor TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  payload_json TEXT NOT NULL DEFAULT '{}',
  config_hash TEXT NOT NULL DEFAULT '',
  model TEXT,
  ts_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_ledger_prev ON ledger_entries(prev_hash) WHERE prev_hash != '';
CREATE TABLE IF NOT EXISTS config_snapshots (
  config_hash TEXT PRIMARY KEY, task_id TEXT, json TEXT NOT NULL, created_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks (
  task_id TEXT PRIMARY KEY, slug TEXT, goal TEXT, status TEXT,
  workspace_dir TEXT, shadow_dir TEXT, config_hash TEXT,
  spent_tokens INTEGER DEFAULT 0, step_count INTEGER DEFAULT 0,
  outcome TEXT, next_action TEXT, created_ms INTEGER, updated_ms INTEGER
);
CREATE TABLE IF NOT EXISTS steps (
  step_id TEXT PRIMARY KEY, task_id TEXT, seq_in_task INTEGER, kind TEXT, status TEXT,
  tool_name TEXT, args_cas TEXT, result_cas TEXT, envelope_json TEXT, model TEXT,
  prompt_tokens INTEGER DEFAULT 0, completion_tokens INTEGER DEFAULT 0,
  latency_ms INTEGER DEFAULT 0, error_class TEXT, ts_ms INTEGER
);
CREATE TABLE IF NOT EXISTS leases (
  task_id TEXT PRIMARY KEY, owner_id TEXT, acquired_ms INTEGER, heartbeat_ms INTEGER, expires_ms INTEGER
);
CREATE TABLE IF NOT EXISTS doctor_snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER, json TEXT);
"""


def entry_preimage(prev_hash, kind, task_id, step_id, actor, summary, payload, config_hash, model, ts_ms):
    return canonical({
        "prev_hash": prev_hash, "kind": kind, "task_id": task_id, "step_id": step_id,
        "actor": actor, "summary": summary, "payload": payload,
        "config_hash": config_hash, "model": model, "ts_ms": ts_ms,
    })


class Ledger:
    """Thread-safe single-writer ledger. `lock` is THE lock: kernel shares it."""

    def __init__(self, db_path):
        self.db_path = str(db_path)
        self.lock = threading.RLock()
        # Owner-only from birth (no umask-readable window between
        # sqlite connect and the post-init chmod below).
        import os as _os
        _parent = _os.path.dirname(_os.path.abspath(self.db_path))
        _os.makedirs(_parent, exist_ok=True)
        if not _os.path.exists(self.db_path):
            _fd = _os.open(self.db_path, _os.O_CREAT | _os.O_WRONLY, 0o600)
            _os.close(_fd)
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=FULL")
            self.conn.executescript(SCHEMA)
        # Ledger contains goals/tool summaries: owner-only like the vault.
        import os as _os
        for _suffix in ("", "-wal", "-shm"):
            try:
                _os.chmod(self.db_path + _suffix, 0o600)
            except OSError:
                pass
        # Keyed-chain setup (see module docstring): load/create the
        # HMAC key and persist the cutover seq on first keyed init.
        self._mac_key = self._load_or_create_key()
        self._hmac_from = self._ensure_hmac_cutover()

    def _load_or_create_key(self):
        env_key = os.environ.get("KYOUDAI_LEDGER_KEY", "").strip()
        if env_key:
            try:
                return bytes.fromhex(env_key)
            except ValueError:
                return env_key.encode("utf-8")
        key_path = self.db_path + ".key"
        try:
            if os.path.exists(key_path):
                raw = open(key_path, encoding="utf-8").read().strip()
                if raw:
                    return bytes.fromhex(raw)
            key = os.urandom(32)
            fd = os.open(key_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            try:
                os.write(fd, key.hex().encode("ascii"))
            finally:
                os.close(fd)
            return key
        except Exception:  # noqa: BLE001 - fall back to plain chain, loudly
            print(f"[kyoudai] WARNING: ledger key unavailable for {key_path}; "
                  "chain stays unkeyed (SHA-256 only)")
            return None

    def _ensure_hmac_cutover(self):
        """First seq sealed with HMAC. Existing DBs keep their history
        on plain SHA-256; the next entry after upgrade is the first
        keyed one. Fresh DBs are keyed from seq 1."""
        with self.lock:
            row = self.conn.execute(
                "SELECT value FROM meta WHERE key='hmac_from_seq'").fetchone()
            if row:
                try:
                    return int(row[0])
                except (TypeError, ValueError):
                    pass
            mx = self.conn.execute(
                "SELECT COALESCE(MAX(seq),0) FROM ledger_entries").fetchone()[0]
            cutover = int(mx) + 1
            self.conn.execute(
                "INSERT OR REPLACE INTO meta(key,value) VALUES('hmac_from_seq',?)",
                (str(cutover),))
            return cutover

    def _entry_hash(self, seq, preimage: bytes) -> str:
        if self._mac_key is not None and seq >= self._hmac_from:
            return hmac.new(self._mac_key, preimage, hashlib.sha256).hexdigest()
        return sha256_hex(preimage)

    def close(self):
        with self.lock:
            self.conn.close()

    def append(self, kind, actor, summary="", payload=None, task_id=None, step_id=None,
               config_hash="", model=None) -> int:
        payload = payload or {}
        with self.lock:
            row = self.conn.execute(
                "SELECT seq,hash FROM ledger_entries ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row["hash"] if row else GENESIS_PREV
            next_seq = int(row["seq"]) + 1 if row else 1
            ts_ms = int(time.time() * 1000)
            # Normalize BEFORE hashing: stored config_hash is "" for
            # None, so the preimage must use the same "" or verify()
            # can never recompute it (live break at seq 6994).
            config_hash = config_hash or ""
            h = self._entry_hash(next_seq, entry_preimage(
                prev, kind, task_id, step_id, actor, summary,
                payload, config_hash, model, ts_ms))
            cur = self.conn.execute(
                """INSERT INTO ledger_entries(prev_hash, hash, task_id, step_id, kind, actor,
                   summary, payload_json, config_hash, model, ts_ms)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (prev, h, task_id, step_id, kind, actor, str(summary),
                 canonical(payload).decode("utf-8"), config_hash or "", model, ts_ms))
            return int(cur.lastrowid)

    def entries(self, task_id=None, limit=50):
        q = ("SELECT seq,prev_hash,hash,task_id,step_id,kind,actor,summary,"
             "payload_json,config_hash,model,ts_ms FROM ledger_entries")
        args = []
        if task_id:
            q += " WHERE task_id=?"
            args.append(task_id)
        q += " ORDER BY seq DESC LIMIT ?"
        args.append(int(limit))
        with self.lock:
            rows = self.conn.execute(q, args).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                import json as _json
                d["payload"] = _json.loads(d.pop("payload_json") or "{}")
            except Exception:  # noqa: BLE001
                d["payload"] = {}
            out.append(d)
        out.reverse()
        return out

    def verify(self):
        """Recompute the whole chain. Returns (ok, checked, broken_at, head_hash)."""
        with self.lock:
            rows = self.conn.execute(
                "SELECT seq,prev_hash,hash,task_id,step_id,kind,actor,summary,"
                "payload_json,config_hash,model,ts_ms FROM ledger_entries ORDER BY seq ASC").fetchall()
        import json as _json
        prev = GENESIS_PREV
        head = GENESIS_PREV
        for i, r in enumerate(rows):
            d = dict(r)
            try:
                payload = _json.loads(d["payload_json"] or "{}")
            except Exception:  # noqa: BLE001
                return False, i, d["seq"], head
            expect = self._entry_hash(d["seq"], entry_preimage(
                d["prev_hash"], d["kind"], d["task_id"], d["step_id"], d["actor"],
                d["summary"], payload, d["config_hash"], d["model"], d["ts_ms"]))
            if expect != d["hash"] and d["config_hash"] == "":
                # Legacy tolerance: entries appended before the
                # normalization fix hashed config_hash=None (stored
                # as ""). Every other field is still fully verified.
                expect = self._entry_hash(d["seq"], entry_preimage(
                    d["prev_hash"], d["kind"], d["task_id"], d["step_id"], d["actor"],
                    d["summary"], payload, None, d["model"], d["ts_ms"]))
            if d["prev_hash"] != prev or expect != d["hash"]:
                return False, i, d["seq"], head
            prev = d["hash"]
            head = d["hash"]
        return True, len(rows), None, head
