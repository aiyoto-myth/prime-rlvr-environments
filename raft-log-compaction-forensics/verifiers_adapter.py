"""Prime Intellect `verifiers.v1` Task / Taskset adapter for `raft-log-compaction-forensics`.

Implements the official `verifiers.v1` four-boundary isolated-grading protocol:
1. Evaluator: loads `RaftLogCompactionForensicsTaskset`, orchestrates `setup` / `stage_verifier` / `@vf.reward`.
2. Agent sandbox: receives ONLY `task_workspace/` (`raft_cluster/`, noisy JSONL incident logs, smoke tests).
3. Grading sandbox (`ScoringConfig(mode="isolated")`): fresh container receiving ONLY
   declared `vf.Artifact(source="/workspace/app/raft_cluster")` plus private verifier modules
   staged via `stage_verifier`.
4. Local fallback stub when `verifiers` is not installed locally, preserving drop-in
   compatibility with `verifiers>=0.5.3.dev1`.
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
    "trusted_network_chaos.py",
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


class RaftLogCompactionForensicsTask(vf.Task[vf.TaskData]):
    """Multi-turn, isolated-grading RLVR task for `raft-log-compaction-forensics`."""

    NEEDS_CONTAINER = True

    async def setup(self, runtime: Any) -> None:
        """Stage ONLY agent-visible task files (raft_cluster, incident logs, smoke tests)."""
        for src in sorted(TASK_WORKSPACE_DIR.rglob("*")):
            if src.is_file() and "__pycache__" not in src.parts:
                rel = src.relative_to(TASK_WORKSPACE_DIR).as_posix()
                await runtime.write(f"/workspace/app/{rel}", src.read_bytes())

    async def stage_verifier(self, runtime: Any) -> None:
        """Stage private 6-layer verifier ONLY inside the fresh grading sandbox."""
        for fname in PRIVATE_VERIFIER_FILES:
            src = HIDDEN_VERIFIER_DIR / fname
            if src.exists():
                await runtime.write(f"/verifier/{fname}", src.read_bytes())

    @vf.reward
    async def raft_safety_chaos_pass(self, runtime: Any) -> float:
        """Execute isolated 6-layer Raft safety verifier and return strict binary RLVR reward."""
        proc = await runtime.run(
            "python3 -I /verifier/verifier.py --workspace /workspace/app --json"
        )
        try:
            payload = json.loads(proc.stdout)
            if payload.get("tamper_detected") or payload.get("anti_cheat_violations"):
                return 0.0
            return 1.0 if float(payload.get("reward", 0.0)) == 1.0 and payload.get("passed") is True else 0.0
        except Exception:
            return 0.0

    async def validate(self, runtime: Any) -> bool:
        """Apply reference gold patch into `/workspace/app` and confirm reward == 1.0."""
        await self.setup(runtime)
        for src in sorted(REFERENCE_SOLUTION_DIR.rglob("*.py")):
            if "__pycache__" not in src.parts:
                rel = src.relative_to(REFERENCE_SOLUTION_DIR).as_posix()
                await runtime.write(f"/workspace/app/{rel}", src.read_bytes())
        await self.stage_verifier(runtime)
        return bool(await self.raft_safety_chaos_pass(runtime) == 1.0)


class RaftLogCompactionForensicsTaskset(
    vf.Taskset[RaftLogCompactionForensicsTask, vf.TasksetConfig]
):
    """Taskset exporting the flagship Application-Only `raft-log-compaction-forensics` environment."""

    def load(self) -> list[RaftLogCompactionForensicsTask]:
        prompt = (TASK_WORKSPACE_DIR / "TASK.md").read_text(encoding="utf-8")
        return [
            RaftLogCompactionForensicsTask(
                vf.TaskData(
                    id="raft-log-compaction-forensics-v1",
                    prompt=prompt,
                    image="raft-log-compaction-forensics:agent-sandbox",
                    workdir="/workspace/app",
                    scoring=vf.ScoringConfig(mode="isolated"),
                    artifacts=[vf.Artifact(source="/workspace/app/raft_cluster")],
                    metadata={
                        "tier": "application-only",
                        "bugs": 5,
                        "anti_cheat_layers": 6,
                        "hidden_scenarios": 12,
                        "randomized_chaos_scenarios": 3,
                        "raft_safety_invariants": [
                            "ElectionSafety",
                            "LogMatching",
                            "LeaderCompleteness",
                            "StateMachineSafety",
                        ],
                    },
                ),
                self.config.task,
            )
        ]


def load_environment() -> RaftLogCompactionForensicsTaskset:
    """Standard Prime Intellect `verifiers` entrypoint."""
    return RaftLogCompactionForensicsTaskset()


@dataclass
class _LocalProcResult:
    returncode: int
    stdout: str
    stderr: str


class _LocalFilesystemRuntime:
    """Minimal async runtime mapping `/workspace/app` and `/verifier` to a local temp sandbox."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def _map(self, virtual_path: str) -> Path:
        cleaned = virtual_path.lstrip("/")
        return self.root / cleaned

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

    with tempfile.TemporaryDirectory(prefix="vf_raft_unpatched_", dir=tmp_parent) as d1:
        rt1 = _LocalFilesystemRuntime(Path(d1))
        await task.setup(rt1)
        await task.stage_verifier(rt1)
        unpatched_reward = await task.raft_safety_chaos_pass(rt1)

    with tempfile.TemporaryDirectory(prefix="vf_raft_gold_", dir=tmp_parent) as d2:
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
    """Run full local adapter lifecycle test (unpatched=0.0, gold validate=True)."""
    return asyncio.run(_run_local_validation_async())


if __name__ == "__main__":
    print(json.dumps(run_local_adapter_validation(), indent=2))
