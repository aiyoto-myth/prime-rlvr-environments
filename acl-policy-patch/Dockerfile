# Multi-stage isolated grading Dockerfile for acl-policy-patch (verifiers.v1 compatible)
# Designed for ScoringConfig(mode="isolated"):
#   - Agent container runs as unprivileged `agent` user with ONLY /workspace/app visible.
#   - Grading container starts fresh, mounts ONLY declared policy_engine/*.py artifacts,
#     and stages /verifier (root-owned, read-only) after agent execution finishes.

FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0

RUN useradd --create-home --shell /bin/bash --uid 10001 agent

# ---------------------------------------------------------------------------
# Stage 1: Agent runtime image (zero visibility into hidden_verifier/)
# ---------------------------------------------------------------------------
FROM base AS agent-sandbox

WORKDIR /workspace/app
COPY task_workspace/ /workspace/app/
RUN chown -R agent:agent /workspace/app \
    && chmod -R u+rwX,go-rwx /workspace/app

USER agent
CMD ["bash"]

# ---------------------------------------------------------------------------
# Stage 2: Fresh isolated grading image (mounts agent artifacts + hidden verifier)
# ---------------------------------------------------------------------------
FROM base AS grading-sandbox

WORKDIR /grading
COPY --chown=root:root task_workspace/ /grading/template_workspace/
COPY --chown=root:root hidden_verifier/ /grading/hidden_verifier/
RUN chmod -R a-w /grading/hidden_verifier /grading/template_workspace

# Expected mount at runtime: -v /path/to/agent/workspace:/agent_submission:ro
ENTRYPOINT ["python3", "-I", "/grading/hidden_verifier/verifier.py"]
CMD ["--workspace", "/agent_submission", "--json"]
