"""Prime Intellect `verifiers.v1` Task / Taskset adapter for `http-proxy-smuggle-fix`.

Implements the `verifiers.v1` isolated-grading protocol (`ScoringConfig(mode="isolated")`):
- `setup(runtime)`: stages ONLY `task_workspace/` into `/workspace/app`.
- `stage_verifier(runtime)`: stages private 5-layer verifier into `/verifier` in the
  fresh grading sandbox.
- `@vf.reward`: runs `python3 -I /verifier/verifier.py --workspace /workspace/app --json`
  and returns strict binary reward (`1.0` or `0.0`).
- `validate(runtime)`: applies `reference_solution/` and proves reward == `1.0`.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ENV_ROOT = Path(__file__).resolve().parent
TASK_WORKSPACE_DIR = ENV_ROOT / "task_workspace"
HIDDEN_VERIFIER_DIR = ENV_ROOT / "hidden_verifier"
REFERENCE_SOLUTION_DIR = ENV_ROOT / "reference_solution"

PRIVATE_VERIFIER_FILES = (
    "verifier.py",
    "hidden_tests.py",
    "candidate_worker.py",
    "manifest.sha256.json",
)

try:
    import verifiers.v1 as vf  # type: ignore[import-not-found]

    HAS_VERIFIERS = True
except ImportError:
    HAS_VERIFIERS = False

    class _StubArtifact:
        def __init__(self, source: str) -> None:
            self.source = source

    class _StubScoringConfig:
        def __init__(self, mode: str = "isolated") -> None:
            self.mode = mode

    class _StubTaskData:
        def __init__(self, **kwargs: Any) -> None:
            for k, v in kwargs.items():
                setattr(self, k, v)

    class _StubTaskConfig:
        pass

    class _StubTasksetConfig:
        task = _StubTaskConfig()

    class _StubTask:
        def __init__(self, data: Any, config: Any = None) -> None:
            self.data = data
            self.config = config

        def __class_getitem__(cls, item: Any) -> type:
            return cls

    class _StubTaskset:
        def __init__(self, config: Any = None) -> None:
            self.config = config or _StubTasksetConfig()

        def __class_getitem__(cls, item: Any) -> type:
            return cls

    class _StubVf:
        Artifact = _StubArtifact
        ScoringConfig = _StubScoringConfig
        TaskData = _StubTaskData
        TaskConfig = _StubTaskConfig
        TasksetConfig = _StubTasksetConfig
        Task = _StubTask
        Taskset = _StubTaskset
        Runtime = Any

        @staticmethod
        def reward(fn: Any) -> Any:
            return fn

    vf = _StubVf()  # type: ignore[assignment]


class HttpProxySmuggleFixTask(vf.Task[vf.TaskData]):
    """Isolated-grading RLVR task for `http-proxy-smuggle-fix`."""

    NEEDS_CONTAINER = True

    async def setup(self, runtime: Any) -> None:
        for src in sorted(TASK_WORKSPACE_DIR.rglob("*")):
            if src.is_file() and "__pycache__" not in src.parts:
                rel = src.relative_to(TASK_WORKSPACE_DIR).as_posix()
                await runtime.write(f"/workspace/app/{rel}", src.read_bytes())

    async def stage_verifier(self, runtime: Any) -> None:
        for fname in PRIVATE_VERIFIER_FILES:
            src = HIDDEN_VERIFIER_DIR / fname
            if src.exists():
                await runtime.write(f"/verifier/{fname}", src.read_bytes())

    @vf.reward
    async def proxy_smuggle_fix_pass(self, runtime: Any) -> float:
        proc = await runtime.run(
            "python3 -I /verifier/verifier.py --workspace /workspace/app --json"
        )
        try:
            payload = json.loads(proc.stdout)
            if payload.get("tamper_detected") or payload.get("anti_cheat_violations"):
                return 0.0
            return (
                1.0
                if float(payload.get("reward", 0.0)) == 1.0 and payload.get("passed") is True
                else 0.0
            )
        except Exception:
            return 0.0

    async def validate(self, runtime: Any) -> bool:
        await self.setup(runtime)
        for src in sorted(REFERENCE_SOLUTION_DIR.rglob("*.py")):
            if "__pycache__" not in src.parts:
                rel = src.relative_to(REFERENCE_SOLUTION_DIR).as_posix()
                await runtime.write(f"/workspace/app/{rel}", src.read_bytes())
        await self.stage_verifier(runtime)
        return bool(await self.proxy_smuggle_fix_pass(runtime) == 1.0)


class HttpProxySmuggleFixTaskset(vf.Taskset[HttpProxySmuggleFixTask, vf.TasksetConfig]):
    """Taskset exporting the Open Access `http-proxy-smuggle-fix` environment."""

    def load(self) -> list[HttpProxySmuggleFixTask]:
        prompt = (TASK_WORKSPACE_DIR / "TASK.md").read_text(encoding="utf-8")
        return [
            HttpProxySmuggleFixTask(
                vf.TaskData(
                    id="http-proxy-smuggle-fix-v1",
                    prompt=prompt,
                    image="http-proxy-smuggle-fix:agent-sandbox",
                    workdir="/workspace/app",
                    scoring=vf.ScoringConfig(mode="isolated"),
                    artifacts=[vf.Artifact(source="/workspace/app/edge_proxy")],
                    metadata={
                        "tier": "open-access",
                        "bugs": 4,
                        "rfc_standard": "RFC 9110 / RFC 9112",
                        "anti_cheat_layers": 5,
                        "deterministic_hidden_cases": 14,
                        "randomized_smuggling_cases": 4,
                    },
                ),
                self.config.task,
            )
        ]


def load_environment() -> HttpProxySmuggleFixTaskset:
    """Standard Prime Intellect `verifiers` entrypoint."""
    return HttpProxySmuggleFixTaskset()


@dataclass
class _LocalProcResult:
    returncode: int
    stdout: str
    stderr: str


class _LocalFilesystemRuntime:
    def __init__(self, root: Path) -> None:
        self.root = root

    def _map(self, virtual_path: str) -> Path:
        return self.root / virtual_path.lstrip("/")

    async def write(self, virtual_path: str, data: bytes) -> None:
        target = self._map(virtual_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    async def run(self, command: str) -> _LocalProcResult:
        cmd = command.replace("/verifier/", f"{self._map('/verifier')}/").replace(
            "/workspace/app", str(self._map("/workspace/app"))
        )
        cmd = cmd.replace("python3 ", f"{sys.executable} ", 1)
        proc = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=20.0,
            check=False,
        )
        return _LocalProcResult(proc.returncode, proc.stdout, proc.stderr)


async def _run_local_validation_async() -> dict[str, Any]:
    ts = load_environment()
    tasks = ts.load()
    task = tasks[0]
    shm = Path("/dev/shm")
    tmp_parent = str(shm) if shm.is_dir() and os.access(shm, os.W_OK) else None

    with tempfile.TemporaryDirectory(prefix="vf_proxy_unpatched_", dir=tmp_parent) as d1:
        rt1 = _LocalFilesystemRuntime(Path(d1))
        await task.setup(rt1)
        await task.stage_verifier(rt1)
        unpatched_reward = await task.proxy_smuggle_fix_pass(rt1)

    with tempfile.TemporaryDirectory(prefix="vf_proxy_gold_", dir=tmp_parent) as d2:
        rt2 = _LocalFilesystemRuntime(Path(d2))
        gold_valid = await task.validate(rt2)

    return {
        "has_verifiers_pkg": HAS_VERIFIERS,
        "task_count": len(tasks),
        "task_id": task.data.id,
        "scoring_mode": task.data.scoring.mode,
        "artifact_sources": [a.source for a in task.data.artifacts],
        "local_runtime_unpatched_reward": unpatched_reward,
        "local_runtime_gold_validate_passed": gold_valid,
    }


def run_local_adapter_validation() -> dict[str, Any]:
    return asyncio.run(_run_local_validation_async())


if __name__ == "__main__":
    print(json.dumps(run_local_adapter_validation(), indent=2))
