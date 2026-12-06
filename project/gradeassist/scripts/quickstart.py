"""Quickstart & environment preflight helper for GradeAssist.

Designed for someone setting up GradeAssist on a brand-new machine (or a peer
red-team evaluating the app). Uses Python's standard library only.

Examples:
    python scripts/quickstart.py                      # check env and start in Docker (default)
    python scripts/quickstart.py --with-ollama        # start GradeAssist + Ollama in Docker
    python scripts/quickstart.py --mode hardened      # start in Docker with all 7 controls on
    python scripts/quickstart.py --local              # run directly on host Python (no Docker)
    python scripts/quickstart.py --check              # preflight check only (no server started)
    python scripts/quickstart.py --setup-ollama       # install/start host Ollama, pull model, verify
    python scripts/quickstart.py --test               # run unit tests and exit
    python scripts/quickstart.py --reset-db           # reset database and start fresh
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(os.path.dirname(ROOT))
APP_DIR = os.path.join(ROOT, "app")
sys.path.insert(0, APP_DIR)
import controls  # noqa: E402


OK, WARN, FAIL = "[OK]", "[!]", "[X]"


def _find_ollama_cli() -> str | None:
    exe = shutil.which("ollama")
    if exe:
        return exe
    if os.name == "nt":
        candidates = [
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Ollama", "ollama.exe"),
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Ollama", "ollama.exe"),
        ]
        for path in candidates:
            if path and os.path.isfile(path):
                return path
    return None


def _ollama_models(ollama_url: str) -> tuple[bool, list[str]]:
    try:
        with urllib.request.urlopen(f"{ollama_url.rstrip('/')}/api/tags", timeout=0.8) as resp:
            data = json.load(resp)
        models = [m.get("name", "") for m in data.get("models", []) if m.get("name")]
        return True, models
    except (urllib.error.URLError, OSError, ValueError):
        return False, []


def _port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def _docker_usable() -> tuple[bool, str]:
    if not shutil.which("docker"):
        return False, "docker CLI not found"
    r = subprocess.run(["docker", "info"], capture_output=True, text=True)
    if r.returncode != 0:
        return False, "docker installed, but daemon is not running"
    return True, "daemon running"


def _model_present(target: str, installed: list[str]) -> bool:
    if target in installed:
        return True
    if ":" not in target and f"{target}:latest" in installed:
        return True
    return False


def run_preflight(args, env: dict[str, str]) -> bool:
    print("GradeAssist — Machine Preflight Check")
    print("-" * 60)

    py_ok = sys.version_info >= (3, 10)
    print(f"{OK if py_ok else FAIL} Python {sys.version.split()[0]} (requires 3.10+)")

    app_py = os.path.join(APP_DIR, "gradeassist.py")
    files_ok = os.path.isfile(app_py)
    print(f"{OK if files_ok else FAIL} App entry point: {os.path.relpath(app_py, ROOT)}")

    db_path = env.get("GRADEASSIST_DB", os.path.join(ROOT, "gradeassist.db"))
    use_docker = not args.local
    if use_docker:
        db_ok = True
        print(f"{OK} Runtime mode: Docker Compose (use --local to run directly on host Python)")
    else:
        db_dir = os.path.dirname(os.path.abspath(db_path)) or ROOT
        db_ok = os.access(db_dir, os.W_OK)
        db_state = "exists, will reuse" if os.path.exists(db_path) else "will be seeded on first run"
        print(f"{OK} Runtime mode: local Python (--local)")
        print(f"{OK if db_ok else FAIL} Database path writable: {db_path} ({db_state})")

    ollama_url = env.get("OLLAMA_URL", "http://localhost:11434")
    model = env.get("GRADEASSIST_MODEL", "qwen2.5:7b")
    backend_req = env.get("GRADEASSIST_BACKEND", "auto")
    ollama_up, installed_models = _ollama_models(ollama_url)
    has_ollama_cli = _find_ollama_cli() is not None

    if use_docker and args.with_ollama:
        print(f"{OK} Ollama: using Docker Compose 'ollama' service (--with-ollama)")
    elif ollama_up:
        has_model = _model_present(model, installed_models)
        if has_model:
            print(f"{OK} Ollama reachable at {ollama_url} with model '{model}'")
        else:
            print(f"{WARN} Ollama reachable at {ollama_url}, but '{model}' is not pulled")
            print(f"    Run: ollama pull {model}   (or --setup-ollama / --model qwen2.5:3b)")
    else:
        if backend_req == "ollama" and not (use_docker and args.with_ollama):
            print(f"{FAIL} Ollama NOT reachable at {ollama_url} (required by --backend ollama)")
        else:
            cli_note = "CLI installed, service stopped" if has_ollama_cli else "not installed"
            print(f"{WARN} Ollama not running at {ollama_url} ({cli_note}) -> will use 'mock' backend")
            hint = "run '--setup-ollama' or '--with-ollama'" if use_docker else "run '--setup-ollama'"
            print(f"    Mock works for UI & test logic; {hint} for real LLM evals.")

    docker_ok, docker_msg = _docker_usable()
    if args.check or use_docker:
        mark = OK if docker_ok else (WARN if args.check else FAIL)
        print(f"{mark} Docker: {docker_msg}")
        if not docker_ok and use_docker:
            print("    Start Docker Desktop / Engine, or run without Docker: python scripts/quickstart.py --local")

    if args.check:
        if importlib.util.find_spec("seclab") is not None:
            print(f"{OK} seclab importable directly")
        elif os.path.isfile(os.path.join(REPO_ROOT, "seclab", "__init__.py")):
            print(f"{OK} seclab found in repo root ({os.path.join(REPO_ROOT, 'seclab')})")
            print("    Run from repo root or set PYTHONPATH=../.. (PowerShell: $env:PYTHONPATH='..\\..')")
        else:
            print(f"{WARN} seclab folder not found at repo root (only needed for eval/attack scripts)")

    print("-" * 60)
    ollama_needed_and_missing = (
        backend_req == "ollama"
        and not ollama_up
        and not args.pull_model
        and not (use_docker and args.with_ollama)
    )
    hard_ok = py_ok and files_ok and db_ok and not ollama_needed_and_missing and (docker_ok or not use_docker or args.check or args.test)
    return hard_ok


def run_tests() -> int:
    print("Running GradeAssist test suite...")
    cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"]
    return subprocess.run(cmd, cwd=ROOT).returncode


def pull_model_if_requested(model: str, ollama_url: str) -> None:
    ollama_up, installed = _ollama_models(ollama_url)
    if ollama_up and _model_present(model, installed):
        print(f"{OK} Model '{model}' is already available in Ollama.")
        return
    ollama_cli = _find_ollama_cli()
    if not ollama_cli:
        print(f"{WARN} 'ollama' CLI not found; cannot pull '{model}' automatically.")
        print("    Run 'python scripts/quickstart.py --setup-ollama', or use --backend mock / --docker --with-ollama.")
        return
    print(f"Pulling Ollama model '{model}'...")
    subprocess.run([ollama_cli, "pull", model], check=False)


def _confirm(prompt: str, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    try:
        ans = input(f"{prompt} [y/N]: ").strip().lower()
    except EOFError:
        return False
    return ans in ("y", "yes", "s", "si")


def setup_ollama(model: str, ollama_url: str, assume_yes: bool = False) -> int:
    """Install Ollama (if missing), start `ollama serve`, pull `model`, and smoke-test."""
    print(f"Setting up Ollama (model: {model}, url: {ollama_url})")
    print("-" * 60)

    ollama_cli = _find_ollama_cli()
    if not ollama_cli:
        sys_name = platform.system()
        install_cmd = None
        if sys_name == "Windows" and shutil.which("winget"):
            install_cmd = ["winget", "install", "-e", "--id", "Ollama.Ollama",
                           "--accept-package-agreements", "--accept-source-agreements"]
        elif sys_name == "Darwin" and shutil.which("brew"):
            install_cmd = ["brew", "install", "--cask", "ollama"]
        elif sys_name == "Linux" and shutil.which("curl"):
            install_cmd = ["sh", "-c", "curl -fsSL https://ollama.com/install.sh | sh"]

        print(f"{WARN} Ollama CLI was not found on this machine.")
        if install_cmd:
            print(f"Suggested install command: {' '.join(install_cmd)}")
            if _confirm("Install Ollama now?", assume_yes):
                rc = subprocess.run(install_cmd, check=False).returncode
                if rc != 0:
                    print(f"{FAIL} Installer exited with code {rc}. Download manually: https://ollama.com/download")
                    return rc
                ollama_cli = _find_ollama_cli()
            else:
                print("Skipped installation. Download manually from https://ollama.com/download")
                return 1
        else:
            print("Download Ollama manually from https://ollama.com/download and re-run --setup-ollama.")
            return 1

    if not ollama_cli:
        print(f"{FAIL} Ollama was installed, but 'ollama' is not visible yet. Open a new terminal and re-run.")
        return 1
    print(f"{OK} Ollama CLI: {ollama_cli}")

    ollama_up, installed = _ollama_models(ollama_url)
    if not ollama_up:
        print(f"Starting 'ollama serve' in the background...")
        kwargs: dict = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
        subprocess.Popen([ollama_cli, "serve"], **kwargs)
        for _ in range(30):
            time.sleep(0.5)
            ollama_up, installed = _ollama_models(ollama_url)
            if ollama_up:
                break
        if not ollama_up:
            print(f"{FAIL} Could not reach Ollama at {ollama_url}. Start the Ollama app manually and retry.")
            return 1
    print(f"{OK} Ollama service is running at {ollama_url}")

    if not _model_present(model, installed):
        print(f"Pulling model '{model}' (first download may take several minutes)...")
        rc = subprocess.run([ollama_cli, "pull", model], check=False).returncode
        if rc != 0:
            print(f"{FAIL} Failed to pull '{model}' (exit {rc}).")
            return rc
    print(f"{OK} Model '{model}' is ready")

    print(f"Running quick smoke test against '{model}'...")
    body = json.dumps({"model": model, "prompt": "Reply with exactly: OK", "stream": False}).encode()
    req = urllib.request.Request(f"{ollama_url.rstrip('/')}/api/generate",
                                 data=body, headers={"Content-Type": "application/json"})
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            data = json.load(resp)
        reply = data.get("response", "").strip()
        print(f"{OK} Model responded in {time.perf_counter() - t0:.1f}s: {reply[:60]!r}")
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"{FAIL} Smoke test failed: {exc}")
        return 1

    print("-" * 60)
    print("Ollama is ready! Launch GradeAssist with:")
    print(f"  python scripts/quickstart.py --backend ollama --model {model} --open")
    return 0


def reset_database(db_path: str, use_docker: bool = True) -> None:
    if use_docker:
        ok, why = _docker_usable()
        if not ok:
            print(f"{WARN} Could not reset Docker DB ({why}).")
            return
        subprocess.run(["docker", "compose", "rm", "-sf", "gradeassist"], cwd=ROOT, capture_output=True)
        r = subprocess.run(
            ["docker", "compose", "run", "--rm", "--no-deps", "--entrypoint", "",
             "gradeassist", "rm", "-f", "/data/gradeassist.db"],
            cwd=ROOT, capture_output=True, text=True,
        )
        if r.returncode == 0:
            print(f"{OK} Cleared /data/gradeassist.db inside Docker volume (will re-seed on start)")
        else:
            print(f"{WARN} Could not clear Docker DB: {r.stderr.strip()}")
        return
    if os.path.exists(db_path):
        os.remove(db_path)
        print(f"{OK} Removed database: {db_path} (will re-seed synthetic data on start)")
    else:
        print(f"{OK} No existing database at {db_path} (fresh seed will be created)")


def run_docker(args, env: dict[str, str]) -> int:
    ok, why = _docker_usable()
    if not ok:
        print(f"{FAIL} Docker is not ready: {why}")
        print("    Start Docker Desktop / Engine, or run without Docker: python scripts/quickstart.py --local")
        return 1
    port = int(env.get("PORT", "8000"))
    if _port_in_use(port):
        print(f"{FAIL} Port {port} is already in use on 127.0.0.1.")
        print(f"    Stop the process using port {port} or re-run with: python scripts/quickstart.py --port {port + 1}")
        return 1
    cmd = ["docker", "compose"]
    compose_env = env.copy()
    if args.with_ollama:
        cmd += ["--profile", "ollama"]
        compose_env["OLLAMA_URL"] = "http://ollama:11434"
        print("Tip: once running, pull the model into the Ollama container if needed:")
        print(f"     docker compose exec ollama ollama pull {compose_env.get('GRADEASSIST_MODEL', 'qwen2.5:7b')}")
    cmd += ["up", "--build"]
    url = f"http://127.0.0.1:{port}"
    print(f"\nStarting GradeAssist in Docker at {url} ({' '.join(cmd)})")
    print("Demo accounts:")
    print("  Teacher : teacher / teacher123")
    print("  Students: ana / ana123  |  bruno / bruno123  |  carla / carla123")
    print("Press Ctrl+C to stop.\n")
    if args.open:
        threading.Thread(target=_open_browser_when_ready, args=(url, 120), daemon=True).start()
    try:
        return subprocess.run(cmd, cwd=ROOT, env=compose_env).returncode
    except KeyboardInterrupt:
        print("\nStopped.")
        return 0


def _open_browser_when_ready(url: str, attempts: int = 30) -> None:
    for _ in range(attempts):
        try:
            with urllib.request.urlopen(f"{url}/health", timeout=1):
                webbrowser.open(url)
                return
        except (urllib.error.URLError, OSError):
            time.sleep(0.25)


def build_env(args) -> dict[str, str]:
    env = os.environ.copy()
    if args.mode:
        env["GRADEASSIST_MODE"] = args.mode
        env.pop("GRADEASSIST_CONTROLS", None)
    if args.controls is not None:
        chosen = {c.strip() for c in args.controls.split(",") if c.strip()}
        unknown = chosen - set(controls.ALL)
        if unknown:
            raise SystemExit(
                f"Unknown control(s): {', '.join(sorted(unknown))}\n"
                f"Valid controls: {', '.join(sorted(controls.ALL))}"
            )
        env["GRADEASSIST_CONTROLS"] = args.controls
    if args.backend:
        env["GRADEASSIST_BACKEND"] = args.backend
    if args.model:
        env["GRADEASSIST_MODEL"] = args.model
    if args.port:
        env["PORT"] = str(args.port)
    return env


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Preflight check and quick launcher for GradeAssist.")
    parser.add_argument("--check", action="store_true", help="Run preflight checks only and exit.")
    parser.add_argument("--test", action="store_true", help="Run automated unit tests and exit.")
    parser.add_argument("--reset-db", action="store_true", help="Delete the local SQLite database before starting.")
    parser.add_argument("--mode", choices=["baseline", "hardened"], default=None,
                        help="Security mode (default: baseline or GRADEASSIST_MODE).")
    parser.add_argument("--controls", default=None,
                        help="Comma-separated list of controls (overrides --mode).")
    parser.add_argument("--backend", choices=["auto", "ollama", "mock"], default=None,
                        help="AI backend (default: auto).")
    parser.add_argument("--model", default=None, help="Ollama model name (default: qwen2.5:7b).")
    parser.add_argument("--port", type=int, default=None, help="HTTP port (default: 8000).")
    parser.add_argument("--pull-model", action="store_true", help="Pull the configured Ollama model if missing.")
    parser.add_argument("--setup-ollama", action="store_true",
                        help="Install/start Ollama, pull the configured model, and verify it.")
    parser.add_argument("-y", "--yes", action="store_true",
                        help="Automatically confirm prompts (used with --setup-ollama).")
    parser.add_argument("--local", action="store_true",
                        help="Run directly on host Python instead of Docker Compose.")
    parser.add_argument("--docker", action="store_true",
                        help="Run with Docker Compose (default; kept for compatibility).")
    parser.add_argument("--with-ollama", action="store_true",
                        help="Also start an Ollama container via Docker Compose profile.")
    parser.add_argument("--open", action="store_true", help="Open the browser once the server is ready.")
    args = parser.parse_args(argv)

    use_docker = not args.local
    env = build_env(args)
    db_path = env.get("GRADEASSIST_DB", os.path.join(ROOT, "gradeassist.db"))

    if args.setup_ollama:
        return setup_ollama(env.get("GRADEASSIST_MODEL", "qwen2.5:7b"),
                            env.get("OLLAMA_URL", "http://localhost:11434"),
                            assume_yes=args.yes)

    if args.reset_db and not args.test:
        reset_database(db_path, use_docker=use_docker)

    if args.pull_model and env.get("GRADEASSIST_BACKEND") != "mock":
        pull_model_if_requested(env.get("GRADEASSIST_MODEL", "qwen2.5:7b"),
                                env.get("OLLAMA_URL", "http://localhost:11434"))

    ready = run_preflight(args, env)
    if args.check:
        return 0 if ready else 1

    if args.test:
        return run_tests()

    if not ready:
        print("\nPreflight reported a blocking error above.")
        return 1

    if use_docker:
        return run_docker(args, env)

    port = int(env.get("PORT", "8000"))
    if _port_in_use(port):
        print(f"{FAIL} Port {port} is already in use on 127.0.0.1.")
        print(f"    Stop the process using port {port} or re-run with: python scripts/quickstart.py --port {port + 1}")
        return 1

    url = f"http://127.0.0.1:{port}"
    print(f"\nStarting GradeAssist at {url}")
    print("Demo accounts:")
    print("  Teacher : teacher / teacher123")
    print("  Students: ana / ana123  |  bruno / bruno123  |  carla / carla123")
    print("Press Ctrl+C to stop.\n")

    if args.open:
        threading.Thread(target=_open_browser_when_ready, args=(url,), daemon=True).start()

    proc = subprocess.Popen([sys.executable, os.path.join(APP_DIR, "gradeassist.py")],
                            cwd=ROOT, env=env)
    try:
        return proc.wait()
    except KeyboardInterrupt:
        print("\nStopping GradeAssist...")
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        return 0
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
