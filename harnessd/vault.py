"""SecretsVault — dev-grade passphrase vault (NOT production custody).

PBKDF2-HMAC-SHA256 derives enc/mac keys; counter-mode HMAC keystream XOR;
per-entry HMAC tag verified (constant-time) before decrypt. Real keyring
custody (secret-tool) is preferred when present. Custody decision pending
in plan — treat this as obfuscation-grade at-rest protection until then.

Hardening: new writes use 600k PBKDF2 iterations (stored per-file;
legacy 200k files are re-encrypted transparently on first write).
get_configured_passphrase() caches the passphrase after first read and
scrubs KYOUDAI_VAULT_PASSPHRASE from os.environ so it does not linger
in /proc/<pid>/environ for the daemon's lifetime.
"""
import base64
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


class VaultAuthError(Exception):
    """Wrong passphrase, or vault contents failed integrity checks."""


def has_real_keyring() -> bool:
    return shutil.which("secret-tool") is not None


def get_passphrase_from_keyring(service="kyoudai", account="vault"):
    """Fetch passphrase from desktop keyring via secret-tool. None when unavailable."""
    if not has_real_keyring():
        return None
    try:
        r = subprocess.run(["secret-tool", "lookup", "service", service, "account", account],
                           capture_output=True, timeout=5, text=True)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except Exception:  # noqa: BLE001
        pass
    return None


def store_passphrase_in_keyring(passphrase, service="kyoudai", account="vault"):
    if not passphrase or not has_real_keyring():
        return False
    try:
        r = subprocess.run(["secret-tool", "store", "--label=Kyoudai", "service", service,
                            "account", account],
                           input=str(passphrase) + "\n", capture_output=True, timeout=10, text=True)
        return r.returncode == 0
    except Exception:  # noqa: BLE001
        return False


def keyring_status():
    return {"secret_tool": has_real_keyring(),
            "entry_present": get_passphrase_from_keyring() is not None}


_PASSPHRASE_CACHE = {"value": None, "primed": False}


def prime_passphrase_cache():
    """Daemon-startup priming: read env (or keyring) ONCE, scrub the
    env var so the passphrase does not linger in /proc/<pid>/environ,
    and cache it process-wide. Library/test paths that never prime
    keep the original read-env-every-time behavior (test isolation
    depends on env changes taking effect immediately)."""
    pw = os.environ.pop("KYOUDAI_VAULT_PASSPHRASE", None) \
        or get_passphrase_from_keyring()
    _PASSPHRASE_CACHE["value"] = pw
    _PASSPHRASE_CACHE["primed"] = True
    return pw


def get_configured_passphrase():
    if _PASSPHRASE_CACHE["primed"]:
        return _PASSPHRASE_CACHE["value"]
    return os.environ.get("KYOUDAI_VAULT_PASSPHRASE") \
        or get_passphrase_from_keyring()


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hmac.new(key, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest())
        counter += 1
    return bytes(out[:length])


def _xor(data: bytes, stream: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, stream))


class SecretsVault:
    ITERATIONS = 600_000        # current write target (OWASP-tier)
    LEGACY_ITERATIONS = 200_000  # pre-hardening files without a stored count

    def __init__(self, path, passphrase):
        if not passphrase:
            raise VaultAuthError("passphrase required")
        self.path = Path(path)
        self._passphrase = passphrase
        self._keys_cache = {}

    @classmethod
    def _iterations_of(cls, data) -> int:
        try:
            n = int((data or {}).get("iterations") or 0)
        except (TypeError, ValueError):
            n = 0
        return n if n > 0 else cls.LEGACY_ITERATIONS

    # Process-wide derived-key cache: the daemon opens vaults per
    # operation, and at 600k iterations re-deriving per instance is
    # the dominant cost. Keyed by (passphrase digest, salt, iters);
    # holds a handful of entries (one per vault file) in practice.
    _derived_cache = {}

    def _derive_keys(self, salt: bytes, iterations=None):
        iterations = int(iterations or self.ITERATIONS)
        pw_digest = hashlib.sha256(self._passphrase.encode("utf-8")).digest()
        cache_key = (pw_digest, salt, iterations)
        hit = self._derived_cache.get(cache_key)
        if hit is None:
            master = hashlib.pbkdf2_hmac("sha256", self._passphrase.encode("utf-8"),
                                         salt, iterations, dklen=64)
            hit = (master[:32], master[32:])
            if len(self._derived_cache) < 32:
                self._derived_cache[cache_key] = hit
        return hit

    def _tag(self, mac_key, name, nonce, ct):
        return hmac.new(mac_key, name.encode("utf-8") + b"\x00" + nonce + ct, hashlib.sha256).digest()

    def _load(self):
        if not self.path.is_file():
            return {"salt": _b64e(os.urandom(16)), "entries": {},
                    "iterations": self.ITERATIONS}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or "salt" not in data or "entries" not in data:
                raise ValueError("bad vault format")
            return data
        except Exception as e:  # noqa: BLE001
            raise VaultAuthError(f"corrupt vault file: {e}") from e

    def _load_for_write(self):
        data = self._load()
        iterations = self._iterations_of(data)
        if iterations < self.ITERATIONS and data["entries"]:
            # Transparent upgrade: decrypt with legacy params, re-seal
            # every entry under a fresh salt at current iterations.
            plain = {}
            for _name, _entry in data["entries"].items():
                plain[_name] = self._decrypt_entry(data, _name, _entry)
            new_salt = os.urandom(16)
            new_entries = {_n: self._encrypt_entry(new_salt, _n, _v)
                           for _n, _v in plain.items()}
            self._save(new_salt, new_entries, self.ITERATIONS)
            return new_salt, new_entries
        return _b64d(data["salt"]), data["entries"]

    def _save(self, salt: bytes, entries, iterations=None):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"salt": _b64e(salt), "entries": entries,
                              "iterations": int(iterations or self.ITERATIONS)})
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), prefix=".vault-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(payload)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _encrypt_entry(self, salt: bytes, name: str, value: str, iterations=None):
        enc_key, mac_key = self._derive_keys(salt, iterations)
        nonce = os.urandom(16)
        pt = str(value).encode("utf-8")
        ct = _xor(pt, _keystream(enc_key, nonce, len(pt)))
        return {"nonce": _b64e(nonce), "ct": _b64e(ct),
                "tag": _b64e(self._tag(mac_key, name, nonce, ct))}

    def _decrypt_entry(self, data, name: str, entry) -> str:
        iterations = self._iterations_of(data)
        salt = _b64d(data["salt"])
        enc_key, mac_key = self._derive_keys(salt, iterations)
        try:
            nonce = _b64d(entry["nonce"])
            ct = _b64d(entry["ct"])
            tag = _b64d(entry["tag"])
        except (KeyError, TypeError, ValueError) as exc:
            raise VaultAuthError(f"corrupt vault entry: {name!r}") from exc
        if not hmac.compare_digest(tag, self._tag(mac_key, name, nonce, ct)):
            raise VaultAuthError("vault authentication failed (wrong passphrase or tampered entry)")
        return _xor(ct, _keystream(enc_key, nonce, len(ct))).decode("utf-8")

    def set(self, name: str, value: str):
        if not name:
            raise VaultAuthError("entry name required")
        salt, entries = self._load_for_write()
        entries[name] = self._encrypt_entry(salt, name, value)
        self._save(salt, entries)

    def get(self, name: str):
        data = self._load()
        entry = data["entries"].get(name)
        if entry is None:
            return None
        return self._decrypt_entry(data, name, entry)

    def delete(self, name: str) -> bool:
        data = self._load()
        if name not in data["entries"]:
            return False
        salt, entries = self._load_for_write()
        del entries[name]
        self._save(salt, entries)
        return True

    def names(self) -> list:
        return sorted(self._load()["entries"].keys())
