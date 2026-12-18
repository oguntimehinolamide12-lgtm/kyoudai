"""Content-addressed store: blobs named by sha256, write-once."""
import hashlib
import os
import tempfile
from pathlib import Path


class Cas:
    def __init__(self, directory):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    def put(self, data: bytes) -> str:
        h = hashlib.sha256(data).hexdigest()
        dest = self.dir / h
        if dest.exists():
            return h
        fd, tmp = tempfile.mkstemp(dir=str(self.dir), prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.replace(tmp, dest)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return h

    def get(self, h: str):
        """Read a blob by hash, verifying content integrity on read.

        Missing blob -> None (absent is a normal state). Corrupt blob
        (bytes whose sha256 != filename) -> ValueError: callers must
        never silently consume tampered artefacts."""
        p = self.dir / h
        if not p.is_file():
            return None
        data = p.read_bytes()
        if hashlib.sha256(data).hexdigest() != h:
            raise ValueError(f"CAS integrity failure: blob {h} hash mismatch")
        return data

    def exists(self, h: str) -> bool:
        return (self.dir / h).is_file()
