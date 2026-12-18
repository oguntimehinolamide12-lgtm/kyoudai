"""Kyoudai harnessd entrypoint: python3 -m harnessd [--port 17841] [--ui-dir DIR]"""
import argparse
import tomllib
from pathlib import Path

from .api import ApiServer
from .kernel import Kernel

BASE = Path(__file__).resolve().parent.parent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=17841)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--config", default=str(BASE / "config.toml"))
    ap.add_argument("--state-dir", default=str(BASE / "data"))
    ap.add_argument("--ui-dir", default=str(BASE / "ui"))
    ap.add_argument("--frozen-check", action="store_true", help="verify config parses + hash; exit")
    args = ap.parse_args()

    config = tomllib.loads(Path(args.config).read_text(encoding="utf-8"))
    # Scrub the vault passphrase out of the process environment now
    # (cached in-process) so /proc/<pid>/environ stops advertising it.
    try:
        from .vault import prime_passphrase_cache
        prime_passphrase_cache()
    except Exception:  # noqa: BLE001 - vault stays usable via env/keyring reads
        pass
    kernel = Kernel(Path(args.state_dir), config)
    print(f"kyoudai-harnessd config_hash={kernel.config_hash[:16]} state={args.state_dir}", flush=True)
    if args.frozen_check:
        print("frozen-check: OK")
        return
    ui_dir = Path(args.ui_dir)
    if not (ui_dir / "index.html").exists():
        ui_dir = BASE / "ui"
    srv = ApiServer(kernel, host=args.host, port=args.port, ui_dir=ui_dir)
    print(f"listening http://{args.host}:{args.port}  ui={ui_dir}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
