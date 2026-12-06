# GradeAssist — Quickstart

Standard workflow to run **GradeAssist** in an isolated **Docker** container
using **Ollama** (`qwen2.5:7b`) as intended for grading, security testing, and
peer red-teaming. Requires **Docker** and **Python 3.10+** (standard library only).

> **Scope:** GradeAssist binds to `127.0.0.1` only and uses synthetic data only.
> See [`../../../resources/ethics-and-scope.md`](../../../resources/ethics-and-scope.md).

---

## Primary Workflow (Recommended — Docker + Ollama)

### 1. Clone and enter the project

```bash
git clone -b proyecto https://github.com/ELVEGA771/cmp-5006E-fall26.git
cd cmp-5006E-fall26/project/gradeassist
```

### 2. Set up Ollama and pull `qwen2.5:7b`

Run once on the host machine (installs Ollama if missing, starts
`ollama serve`, downloads `qwen2.5:7b` ~4.7 GB, and verifies the model):

```powershell
# Windows (PowerShell)
.\scripts\quickstart.ps1 --setup-ollama
```

```bash
# macOS / Linux
bash scripts/quickstart.sh --setup-ollama
```

*(Make sure Docker Desktop / Docker Engine is running before step 3.)*

### 3. Start GradeAssist in Docker (default)

```powershell
# Windows (PowerShell)
.\scripts\quickstart.ps1 --backend ollama --open                 # baseline mode (vulnerable AI layer)
.\scripts\quickstart.ps1 --backend ollama --mode hardened --open # hardened mode (all 7 controls)
```

```bash
# macOS / Linux
bash scripts/quickstart.sh --backend ollama --open
bash scripts/quickstart.sh --backend ollama --mode hardened --open
```

Verify `"backend": "ollama"` at <http://127.0.0.1:8000/health>, then log in at
<http://127.0.0.1:8000>:

| Role | Username | Password |
|---|---|---|
| Teacher | `teacher` | `teacher123` |
| Students | `ana`, `bruno`, `carla` | `ana123`, `bruno123`, `carla123` |

### Useful options

```bash
python scripts/quickstart.py --check                       # check environment without starting
python scripts/quickstart.py --controls human_review,notes_out --backend ollama
python scripts/quickstart.py --reset-db --backend ollama   # reset container DB and start fresh
python scripts/quickstart.py --port 8001 --backend ollama  # use another port
python scripts/quickstart.py --test                        # run automated unit tests (uses mock)
docker compose down -v                             # stop containers and wipe Docker volumes
```

---

## Alternatives (Only if Needed)

### 1. Run Ollama inside Docker too (`--with-ollama`, no host Ollama install)

```bash
python scripts/quickstart.py --with-ollama --backend ollama
# In a second terminal (first time only):
docker compose exec ollama ollama pull qwen2.5:7b
```

### 2. Run directly on host Python without Docker (`--local`)

Useful if Docker is unavailable or during fast local development:

```bash
python scripts/quickstart.py --local --backend ollama --open
```

### 3. Lighter hardware (smaller model: `qwen2.5:3b`)

If `qwen2.5:7b` is too heavy (~1.9 GB instead of ~4.7 GB; grades less accurately):

```bash
python scripts/quickstart.py --setup-ollama --model qwen2.5:3b
python scripts/quickstart.py --backend ollama --model qwen2.5:3b --open
```

### 4. Without Ollama (`mock` backend — UI & test logic only)

Use only to verify the web interface or deterministic attack logic when Ollama
cannot run (cannot measure real LLM behavior or non-determinism):

```bash
python scripts/quickstart.py --backend mock --open
```

### 5. `seclab` evaluation scripts

`seclab/` is already at the repository root (no `pip install -e .` needed).
When running scripts from `project/gradeassist/`, expose it with `PYTHONPATH`:

```powershell
$env:PYTHONPATH = "..\.."          # macOS/Linux: export PYTHONPATH=../..
```

Model quality check: `python eval/model_check.py --controls baseline --repeats 3 --temperature 0.7`.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `Docker is not ready` | Start Docker Desktop / Docker Engine, or run `python scripts/quickstart.py --local`. |
| `Port 8000 is already in use` | Pass `--port 8001` or stop the previous container/process. |
| `Ollama NOT reachable` | Run `.\scripts\quickstart.ps1 --setup-ollama` (or add `--with-ollama`). |
| Locked out after 5 failed logins (`hardened`) | Wait 15 min or restart the container (`docker compose restart`). |
| Need clean submissions/users | Run `python scripts/quickstart.py --reset-db`. |
| PowerShell blocks `.\scripts\quickstart.ps1` | Run `powershell -ExecutionPolicy Bypass -File .\scripts\quickstart.ps1 ...` or `python scripts/quickstart.py ...`. |
