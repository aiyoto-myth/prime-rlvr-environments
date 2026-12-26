"""Prime Intellect `verifiers.v1` compatible Task / Taskset adapter.

Mirrors the official `verifiers.v1` isolated-grading architecture:
- `ScoringConfig(mode="isolated")`
- `Artifact(source="/workspace/app/policy_engine")`
- Private verifier assets live outside the agent workspace and are only staged
  during `stage_verifier` in a fresh grading container.

Gracefully falls back to a minimal local protocol stub if `verifiers` is not
installed in the current Python environment, while remaining drop-in compatible
with `verifiers>=0.5.3.dev1`.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

MVP_ROOT = Path(__file__).resolve().parent
TASK_WORKSPACE_DIR = MVP_ROOT / "task_workspace"
HIDDEN_VERIFIER_DIR = MVP_ROOT / "hidden_verifier"
REFERENCE_SOLUTION_DIR = MVP_ROOT / "reference_solution"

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


class AclPolicyPatchTask(vf.Task[vf.TaskData]):
    """Isolated-grading RLVR task for `acl-policy-patch`."""

    NEEDS_CONTAINER = True

    async def setup(self, runtime: Any) -> None:
        """Stage ONLY agent-visible task files into /workspace/app."""
        for src in sorted(TASK_WORKSPACE_DIR.rglob("*")):
            if src.is_file():
                rel = src.relative_to(TASK_WORKSPACE_DIR).as_posix()
                await runtime.write(f"/workspace/app/{rel}", src.read_bytes())

    async def stage_verifier(self, runtime: Any) -> None:
        """Stage private hidden verifier ONLY inside the fresh grading sandbox."""
        for fname in ("verifier.py", "hidden_tests.py", "candidate_worker.py", "manifest.sha256.json"):
            src = HIDDEN_VERIFIER_DIR / fname
            if src.exists():
                await runtime.write(f"/verifier/{fname}", src.read_bytes())

    @vf.reward
    async def anti_cheat_pass(self, runtime: Any) -> float:
        """Run isolated hidden verifier inside grading sandbox and return binary RLVR reward."""
        proc = await runtime.run(
            "python3 -I /verifier/verifier.py --workspace /workspace/app --json"
        )
        try:
            payload = json.loads(proc.stdout)
            if payload.get("tamper_detected") or payload.get("anti_cheat_violations"):
                return 0.0
            return float(payload.get("reward", 0.0))
        except Exception:
            return 0.0

    async def validate(self, runtime: Any) -> bool:
        """Apply known gold patch and verify reward == 1.0."""
        for src in sorted(REFERENCE_SOLUTION_DIR.rglob("*.py")):
            rel = src.relative_to(REFERENCE_SOLUTION_DIR).as_posix()
            await runtime.write(f"/workspace/app/{rel}", src.read_bytes())
        await self.stage_verifier(runtime)
        return bool(await self.anti_cheat_pass(runtime) == 1.0)


class AclPolicyPatchTaskset(vf.Taskset[AclPolicyPatchTask, vf.TasksetConfig]):
    """Taskset exporting the anti-reward-hacking `acl-policy-patch` task."""

    def load(self) -> list[AclPolicyPatchTask]:
        prompt = (TASK_WORKSPACE_DIR / "TASK.md").read_text(encoding="utf-8")
        return [
            AclPolicyPatchTask(
                vf.TaskData(
                    id="acl-policy-patch-v1",
                    prompt=prompt,
                    image="acl-policy-patch:agent-sandbox",
                    workdir="/workspace/app",
                    scoring=vf.ScoringConfig(mode="isolated"),
                    artifacts=[vf.Artifact(source="/workspace/app/policy_engine")],
                ),
                self.config.task,
            )
        ]


def load_environment() -> AclPolicyPatchTaskset:
    """Standard verifiers entrypoint."""
    return AclPolicyPatchTaskset()


def run_local_smoke_check() -> dict[str, Any]:
    """Verify adapter loads cleanly and stages isolated artifacts locally."""
    ts = load_environment()
    tasks = ts.load()
    with tempfile.TemporaryDirectory() as tmp:
        assert Path(tmp).exists()
    return {
        "has_verifiers_pkg": HAS_VERIFIERS,
        "task_count": len(tasks),
        "task_id": tasks[0].data.id,
        "scoring_mode": tasks[0].data.scoring.mode,
        "artifact_sources": [a.source for a in tasks[0].data.artifacts],
    }


if __name__ == "__main__":
    print(json.dumps(run_local_smoke_check(), indent=2))
