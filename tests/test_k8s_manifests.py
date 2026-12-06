"""Static checks on deploy/kubernetes/ (DECISIONS D28). Plain text, no YAML dependency.

These run without a cluster. scripts/k8s_smoke.sh checks the same guardrails
against a live kind cluster.
"""
import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
K8S = ROOT / "deploy" / "kubernetes"
FILES = sorted(K8S.glob("*.yaml"))
NOT_LAB_OBJECTS = {"kustomization.yaml", "kind-cluster.yaml"}


def docs():
    out = []
    for f in FILES:
        if f.name in NOT_LAB_OBJECTS:
            continue
        for text in re.split(r"^---\s*$", f.read_text(), flags=re.M):
            kind = re.search(r"^kind:\s*(\w+)\s*$", text, re.M)
            if kind:
                name = re.search(r"^metadata:\s*\n\s+name:\s*(\S+)", text, re.M)
                out.append((f.name, kind.group(1), name.group(1) if name else "", text))
    return out


DOCS = docs()
WORKLOADS = [d for d in DOCS if d[1] in {"Deployment", "Job", "Pod", "StatefulSet", "DaemonSet"}]
POLICIES = [d for d in DOCS if d[1] == "NetworkPolicy"]


def by(kind, name):
    found = [d[3] for d in DOCS if d[1] == kind and d[2] == name]
    assert len(found) == 1, f"expected one {kind}/{name}, found {len(found)}"
    return found[0]


def test_there_are_manifests():
    assert {d[1] for d in DOCS} >= {"Namespace", "ServiceAccount", "NetworkPolicy", "Deployment",
                                    "Job", "Service", "ValidatingAdmissionPolicy"}


def test_kustomization_lists_every_server_manifest():
    listed = set(re.findall(r"^\s+-\s+(\S+\.yaml)\s*$", (K8S / "kustomization.yaml").read_text(), re.M))
    expected = {f.name for f in FILES} - NOT_LAB_OBJECTS - {"researcher-job.yaml", "writer-job.yaml"}
    assert listed == expected


def test_everything_is_in_the_lab_namespace():
    for f, kind, name, text in DOCS:
        if kind in {"Namespace", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"}:
            continue
        assert re.search(r"^\s+namespace:\s*agent-identity-lab\s*$", text, re.M), f"{f}: {kind}/{name}"


def test_namespace_enforces_restricted_pod_security():
    ns = by("Namespace", "agent-identity-lab")
    for mode in ("enforce", "audit", "warn"):
        assert re.search(rf"pod-security\.kubernetes\.io/{mode}:\s*restricted\s*$", ns, re.M), mode


def test_no_secrets_and_no_rbac():
    """The signing key lives in the issuer's memory, and no pod calls the Kubernetes API."""
    kinds = {d[1] for d in DOCS}
    assert not kinds & {"Secret", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"}
    for f in FILES:
        assert "secretKeyRef" not in f.read_text() and "secret:" not in f.read_text(), f.name


def test_every_service_account_mounts_no_token():
    sas = [d for d in DOCS if d[1] == "ServiceAccount"]
    assert {d[2] for d in sas} == {"lab-issuer", "lab-toolserver", "lab-researcher", "lab-writer"}
    for f, _, name, text in sas:
        assert re.search(r"^automountServiceAccountToken:\s*false\s*$", text, re.M), name


REQUIRED_IN_POD = [
    r"serviceAccountName:\s*lab-\w+",
    r"automountServiceAccountToken:\s*false",
    r"enableServiceLinks:\s*false",
    r"runAsNonRoot:\s*true",
    r"runAsUser:\s*10001",
    r"type:\s*RuntimeDefault",
    r"allowPrivilegeEscalation:\s*false",
    r"readOnlyRootFilesystem:\s*true",
    r'drop:\s*\["ALL"\]',
    r"imagePullPolicy:\s*Never",
    r"limits:\s*\n\s+cpu:\s*\S+\s*\n\s+memory:\s*\S+",
]
FORBIDDEN_IN_POD = ["hostNetwork", "hostPID", "hostIPC", "hostPath", "privileged: true", "add:"]


@pytest.mark.parametrize("doc", WORKLOADS, ids=lambda d: f"{d[1]}/{d[2]}")
def test_pod_is_locked_down(doc):
    _, _, _, text = doc
    for pattern in REQUIRED_IN_POD:
        assert re.search(pattern, text), pattern
    for word in FORBIDDEN_IN_POD:
        assert word not in text, word


def test_each_workload_has_its_own_service_account():
    sas = [re.search(r"serviceAccountName:\s*(\S+)", d[3]).group(1) for d in WORKLOADS]
    assert len(sas) == len(set(sas))


def test_default_deny_covers_every_pod_both_ways():
    text = by("NetworkPolicy", "default-deny-all")
    assert re.search(r"^\s+podSelector:\s*\{\}\s*$", text, re.M)
    assert re.search(r'policyTypes:\s*\["Ingress",\s*"Egress"\]', text)
    assert "ingress:" not in text and "egress:" not in text


def selected(text):
    """The spec.podSelector block of a NetworkPolicy, up to policyTypes."""
    return text.split("spec:", 1)[1].split("policyTypes:", 1)[0]


def test_issuer_gets_no_egress_at_all():
    for f, _, name, text in POLICIES:
        if "Egress" in text.split("policyTypes:", 1)[1].splitlines()[0] and "egress:" in text:
            assert "issuer" not in selected(text), name


def test_no_policy_opens_ip_ranges():
    for _, _, name, text in POLICIES:
        assert "ipBlock" not in text, name


def test_only_dns_leaves_the_namespace():
    for _, _, name, text in POLICIES:
        if "namespaceSelector" in text:
            assert name == "dns-egress"
            assert "kubernetes.io/metadata.name: kube-system" in text and "k8s-app: kube-dns" in text
            assert set(re.findall(r"port:\s*(\d+)", text)) == {"53"}


def test_toolserver_call_port_is_not_exposed():
    """Only MCP (8003) is behind the Service and allowed in; /call (8002) is for the probe."""
    svc = by("Service", "toolserver")
    assert re.findall(r"^\s+port:\s*(\d+)", svc, re.M) == ["8003"]
    ingress = by("NetworkPolicy", "toolserver-ingress")
    assert re.findall(r"port:\s*(\d+)", ingress) == ["8003"]


def test_admission_policy_denies_and_is_bound_to_the_lab_namespace():
    vap = by("ValidatingAdmissionPolicy", "agent-identity-lab-pods")
    assert "failurePolicy: Fail" in vap
    assert "object.spec.automountServiceAccountToken == false" in vap
    assert "object.spec.serviceAccountName != 'default'" in vap
    binding = by("ValidatingAdmissionPolicyBinding", "agent-identity-lab-pods")
    assert 'validationActions: ["Deny"]' in binding
    assert "kubernetes.io/metadata.name: agent-identity-lab" in binding


def test_kind_config_turns_off_the_default_cni():
    """kindnet didn't enforce NetworkPolicy in the test sandbox (D28); Cilium did."""
    assert re.search(r"disableDefaultCNI:\s*true", (K8S / "kind-cluster.yaml").read_text())


# --- per-agent identity (D29) -----------------------------------------------------

AGENT_JOBS = {"researcher": by("Job", "researcher"), "writer": by("Job", "writer")}


@pytest.mark.parametrize("agent", sorted(AGENT_JOBS))
def test_each_agent_runs_alone_on_its_own_service_account(agent):
    text = AGENT_JOBS[agent]
    assert re.search(rf"serviceAccountName:\s*lab-{agent}\s*$", text, re.M)
    assert f'"--agent", "{agent}"' in text


@pytest.mark.parametrize("agent", sorted(AGENT_JOBS))
def test_agent_pod_projects_a_short_token_for_the_issuer_only(agent):
    text = AGENT_JOBS[agent]
    block = text.split("serviceAccountToken:", 1)[1]
    assert re.search(r"audience:\s*agent-identity-lab-issuer\s*$", block, re.M)
    assert int(re.search(r"expirationSeconds:\s*(\d+)", block).group(1)) <= 3600
    assert '"--identity-token-file", "/var/run/secrets/lab/identity/token"' in text
    assert "/var/run/secrets/kubernetes.io" not in text


def test_only_agent_pods_project_tokens():
    for f, kind, name, text in WORKLOADS:
        if name not in AGENT_JOBS:
            assert "serviceAccountToken" not in text, f"{kind}/{name}"


def test_issuer_checks_cluster_tokens_from_a_configmap():
    text = by("Deployment", "issuer")
    for arg in ('"--cluster-jwks", "/cluster/jwks.json"', '"--cluster-audience", "agent-identity-lab-issuer"',
                '"--cluster-namespace", "agent-identity-lab"', '"--cluster-issuer"'):
        assert arg in text, arg
    assert re.search(r"configMap:\s*\n\s+name:\s*cluster-jwks", text)


def test_admission_policy_limits_projected_tokens():
    vap = by("ValidatingAdmissionPolicy", "agent-identity-lab-pods")
    assert "s.serviceAccountToken.audience == 'agent-identity-lab-issuer'" in vap
    assert "s.serviceAccountToken.expirationSeconds <= 3600" in vap


def test_service_account_names_match_the_issuer_mapping():
    from issuer.agents import AGENT_SCOPES, AGENT_SERVICE_ACCOUNTS
    assert set(AGENT_SERVICE_ACCOUNTS.values()) == set(AGENT_SCOPES)
    assert set(AGENT_SERVICE_ACCOUNTS) == {f"lab-{a}" for a in AGENT_JOBS}
