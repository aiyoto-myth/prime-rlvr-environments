# Multi-stage isolated RLVR Dockerfile for `http-proxy-smuggle-fix` (`verifiers.v1`)
# Stage 1 (agent-sandbox):   Unprivileged `agent` user (UID 10001). Contains ONLY
#                            `/workspace/app` (buggy `edge_proxy` + public smoke tests).
#                            Zero visibility into `hidden_verifier/` or `reference_solution/`.
# Stage 2 (grading-sandbox): Fresh root-hardened grading container with read-only
#                            `/grading/hidden_verifier/` (SHA-256 manifest verified).

FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0

RUN useradd --create-home --shell /bin/bash --uid 10001 agent

# ---------------------------------------------------------------------------
# Stage 1: Agent runtime image
# ---------------------------------------------------------------------------
FROM base AS agent-sandbox

WORKDIR /workspace/app
COPY task_workspace/ /workspace/app/
RUN chown -R agent:agent /workspace/app \
    && chmod -R u+rwX,go-rwx /workspace/app

USER agent
CMD ["bash"]

# ---------------------------------------------------------------------------
# Stage 2: Isolated grading image
# ---------------------------------------------------------------------------
FROM base AS grading-sandbox

WORKDIR /grading
COPY --chown=root:root task_workspace/ /grading/template_workspace/
COPY --chown=root:root hidden_verifier/ /grading/hidden_verifier/
RUN chmod -R a-w /grading/hidden_verifier /grading/template_workspace \
    && python3 -I /grading/hidden_verifier/verifier.py --help >/dev/null

# Runtime usage:
#   docker run --rm --network=none --read-only --tmpfs /dev/shm:rw,size=256m \
#     -v /path/to/candidate/workspace:/agent_submission:ro \
#     http-proxy-smuggle-fix:grading-sandbox
ENTRYPOINT ["python3", "-I", "/grading/hidden_verifier/verifier.py"]
CMD ["--workspace", "/agent_submission", "--json"]
