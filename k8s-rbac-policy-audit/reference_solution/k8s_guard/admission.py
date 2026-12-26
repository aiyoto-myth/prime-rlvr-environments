"""Kubernetes Pod Security Admission evaluator (baseline & restricted across all container types)."""

from __future__ import annotations

from typing import Any

from .models import pod_id

BASELINE_ALLOWED_CAPS = frozenset(
    {
        "AUDIT_WRITE",
        "CHOWN",
        "DAC_OVERRIDE",
        "FOWNER",
        "FSETID",
        "KILL",
        "MKNOD",
        "NET_BIND_SERVICE",
        "SETFCAP",
        "SETGID",
        "SETPCAP",
        "SETUID",
        "SYS_CHROOT",
    }
)

RESTRICTED_ALLOWED_CAPS = frozenset({"NET_BIND_SERVICE"})

RESTRICTED_VOLUME_TYPES = frozenset(
    {
        "configMap",
        "csi",
        "downwardAPI",
        "emptyDir",
        "ephemeral",
        "persistentVolumeClaim",
        "projected",
        "secret",
    }
)


def _check_container(kind: str, container: dict[str, Any], profile: str, violations: list[str]) -> None:
    cname = str(container.get("name", "unnamed"))
    prefix = f"{kind}:{cname}"

    if container.get("privileged") is True:
        violations.append(f"{prefix}:privileged")

    seccomp = container.get("seccomp_profile")
    if seccomp == "Unconfined":
        violations.append(f"{prefix}:seccomp_unconfined")

    added_caps = [str(c).upper() for c in container.get("capabilities_add", [])]
    allowed_caps = RESTRICTED_ALLOWED_CAPS if profile == "restricted" else BASELINE_ALLOWED_CAPS
    for cap in added_caps:
        if cap not in allowed_caps:
            violations.append(f"{prefix}:forbidden_capability:{cap}")

    if profile == "restricted":
        if container.get("allow_privilege_escalation") is not False:
            violations.append(f"{prefix}:allow_privilege_escalation")
        if container.get("run_as_non_root") is not True:
            violations.append(f"{prefix}:run_as_non_root")
        if container.get("run_as_user") == 0:
            violations.append(f"{prefix}:run_as_root_uid")
        dropped_caps = {str(c).upper() for c in container.get("capabilities_drop", [])}
        if "ALL" not in dropped_caps:
            violations.append(f"{prefix}:capabilities_drop_all_missing")
        if seccomp not in {"RuntimeDefault", "Localhost"} and seccomp != "Unconfined":
            violations.append(f"{prefix}:seccomp_profile_missing")


def evaluate_pod_security(pod: dict[str, Any], profile: str = "baseline") -> dict[str, Any]:
    """Evaluate a pod against Kubernetes Pod Security Standards (`privileged`, `baseline`, `restricted`)."""
    prof = str(profile or "baseline")
    if prof == "privileged":
        return {"admitted": True, "profile": "privileged", "violations": []}

    violations: list[str] = []

    if pod.get("host_network") is True:
        violations.append("pod:host_network")
    if pod.get("host_pid") is True:
        violations.append("pod:host_pid")
    if pod.get("host_ipc") is True:
        violations.append("pod:host_ipc")

    for vol in pod.get("volumes", []):
        vname = str(vol.get("name", "unnamed"))
        vtype = str(vol.get("type", ""))
        if vtype == "hostPath":
            violations.append(f"pod:host_path_volume:{vname}")
        elif prof == "restricted" and vtype not in RESTRICTED_VOLUME_TYPES:
            violations.append(f"pod:forbidden_volume_type:{vname}:{vtype}")

    for c in pod.get("containers", []):
        _check_container("container", c, prof, violations)
    for ic in pod.get("init_containers", []):
        _check_container("init_container", ic, prof, violations)
    for ec in pod.get("ephemeral_containers", []):
        _check_container("ephemeral_container", ec, prof, violations)

    dedup = sorted(set(violations))
    return {"admitted": len(dedup) == 0, "profile": prof, "violations": dedup}


def audit_pod_security(cluster: dict[str, Any]) -> dict[str, Any]:
    """Evaluate all pods in `cluster` against their respective namespace PodSecurity profiles."""
    ns_profile = {
        str(ns["name"]): str(ns.get("pod_security", "baseline"))
        for ns in cluster.get("namespaces", [])
    }
    admitted: list[str] = []
    rejected: list[str] = []
    violations_by_pod: dict[str, list[str]] = {}

    for pod in cluster.get("pods", []):
        pid = pod_id(pod)
        prof = ns_profile.get(str(pod["namespace"]), "baseline")
        res = evaluate_pod_security(pod, prof)
        if res["admitted"]:
            admitted.append(pid)
        else:
            rejected.append(pid)
            violations_by_pod[pid] = list(res["violations"])

    return {
        "admitted_pods": sorted(admitted),
        "rejected_pods": sorted(rejected),
        "violations_by_pod": {k: violations_by_pod[k] for k in sorted(violations_by_pod)},
    }
