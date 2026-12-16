"""One-command local launcher for Windows/Mac development & demos (no Docker required).

Starts both:
  - Simulated Target Service (demo-app) on http://127.0.0.1:8001
  - AegisOps Core + SRE Console       on http://127.0.0.1:8000
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main() -> None:
    env = os.environ.copy()
    env.setdefault("AEGIS_RUNTIME_MODE", "local")
    env.setdefault("TARGET_APP_URL", "http://127.0.0.1:8001")

    py = sys.executable
    target_cmd = [py, "-m", "uvicorn", "target_app.main:app", "--host", "127.0.0.1", "--port", "8001"]
    aegis_cmd = [py, "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

    print("=" * 68)
    print("  AegisOps Local Demo Launcher")
    print("  Target App (模拟业务靶场) : http://127.0.0.1:8001")
    print("  AegisOps SRE 控制台       : http://127.0.0.1:8000")
    print("  OpenAPI 接口文档          : http://127.0.0.1:8000/docs")
    print("  按 Ctrl+C 优雅停止全部服务")
    print("=" * 68)

    p_target = subprocess.Popen(target_cmd, cwd=str(ROOT), env=env)
    time.sleep(1.2)
    p_aegis = subprocess.Popen(aegis_cmd, cwd=str(ROOT), env=env)

    def shutdown(*_args: object) -> None:
        print("\n正在停止 AegisOps 与模拟靶场...")
        for proc in (p_aegis, p_target):
            if proc.poll() is None:
                proc.terminate()
        for proc in (p_aegis, p_target):
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    try:
        while True:
            if p_target.poll() is not None or p_aegis.poll() is not None:
                break
            time.sleep(0.5)
    finally:
        shutdown()


if __name__ == "__main__":
    main()
