"""Public smoke tests for `k8s-rbac-policy-audit` (intentionally minimal)."""

from __future__ import annotations

import unittest

from k8s_guard import (
    audit_cluster,
    can_perform,
    evaluate_pod_security,
    is_flow_allowed,
)


class SmokeK8sGuardTest(unittest.TestCase):
    def setUp(self) -> None:
        self.cluster = {
            "namespaces": [
                {"name": "app", "labels": {"env": "prod"}, "pod_security": "baseline"},
            ],
            "service_accounts": [
                {"namespace": "app", "name": "web-sa", "groups": []},
                {"namespace": "app", "name": "admin-sa", "groups": []},
            ],
            "roles": [
                {
                    "name": "cm-reader",
                    "namespace": "app",
                    "rules": [
                        {
                            "api_groups": [""],
                            "resources": ["configmaps"],
                            "verbs": ["get", "list"],
                            "resource_names": [],
                        }
                    ],
                }
            ],
            "cluster_roles": [
                {
                    "name": "cluster-admin",
                    "labels": {},
                    "aggregation_selector": None,
                    "rules": [
                        {
                            "api_groups": ["*"],
                            "resources": ["*"],
                            "verbs": ["*"],
                            "resource_names": [],
                        }
                    ],
                }
            ],
            "role_bindings": [
                {
                    "name": "web-cm-read",
                    "namespace": "app",
                    "role_ref": {"kind": "Role", "name": "cm-reader"},
                    "subjects": [{"kind": "ServiceAccount", "namespace": "app", "name": "web-sa"}],
                }
            ],
            "cluster_role_bindings": [
                {
                    "name": "admin-binding",
                    "role_ref": {"kind": "ClusterRole", "name": "cluster-admin"},
                    "subjects": [{"kind": "ServiceAccount", "namespace": "app", "name": "admin-sa"}],
                }
            ],
            "network_policies": [
                {
                    "name": "web-egress",
                    "namespace": "app",
                    "pod_selector": {"role": "web"},
                    "policy_types": ["Egress"],
                    "egress": [{"to": [{"pod_selector": {"role": "api"}}], "ports": [8080]}],
                },
                {
                    "name": "api-ingress",
                    "namespace": "app",
                    "pod_selector": {"role": "api"},
                    "policy_types": ["Ingress"],
                    "ingress": [{"from": [{"pod_selector": {"role": "web"}}], "ports": [8080]}],
                },
            ],
            "pods": [
                {
                    "name": "web-1",
                    "namespace": "app",
                    "labels": {"role": "web"},
                    "service_account": "web-sa",
                    "ports": [80],
                    "host_network": False,
                    "host_pid": False,
                    "host_ipc": False,
                    "volumes": [],
                    "containers": [
                        {
                            "name": "nginx",
                            "image": "nginx:1.27",
                            "privileged": False,
                            "allow_privilege_escalation": False,
                            "run_as_non_root": True,
                            "run_as_user": 1000,
                            "capabilities_add": [],
                            "capabilities_drop": ["ALL"],
                            "seccomp_profile": "RuntimeDefault",
                        }
                    ],
                    "init_containers": [],
                    "ephemeral_containers": [],
                },
                {
                    "name": "api-1",
                    "namespace": "app",
                    "labels": {"role": "api"},
                    "service_account": "web-sa",
                    "ports": [8080],
                    "host_network": False,
                    "host_pid": False,
                    "host_ipc": False,
                    "volumes": [],
                    "containers": [
                        {
                            "name": "api",
                            "image": "api:1.0",
                            "privileged": False,
                            "allow_privilege_escalation": False,
                            "run_as_non_root": True,
                            "run_as_user": 1000,
                            "capabilities_add": [],
                            "capabilities_drop": ["ALL"],
                            "seccomp_profile": "RuntimeDefault",
                        }
                    ],
                    "init_containers": [],
                    "ephemeral_containers": [],
                },
            ],
        }

    def test_basic_direct_rbac(self) -> None:
        sa = {"kind": "ServiceAccount", "namespace": "app", "name": "web-sa"}
        self.assertTrue(can_perform(self.cluster, sa, "", "configmaps", "get", namespace="app"))
        self.assertFalse(can_perform(self.cluster, sa, "", "secrets", "get", namespace="app"))

    def test_basic_netpol_same_ns(self) -> None:
        web, api = self.cluster["pods"][0], self.cluster["pods"][1]
        self.assertTrue(is_flow_allowed(self.cluster, web, api, 8080))
        self.assertFalse(is_flow_allowed(self.cluster, web, api, 9090))

    def test_basic_admission_and_audit(self) -> None:
        web = self.cluster["pods"][0]
        res = evaluate_pod_security(web, "baseline")
        self.assertTrue(res["admitted"])
        report = audit_cluster(self.cluster)
        self.assertIn("sa:app:admin-sa", report["rbac"]["direct_cluster_admins"])


if __name__ == "__main__":
    unittest.main()
