"""The Helm chart (DECISIONS D35) against the plain manifests in deploy/kubernetes/.

Helm isn't needed here. scripts/render_chart.sh renders the chart with its
defaults into charts/rendered/default.yaml; these tests check that the render
is current and that it holds the same objects as deploy/kubernetes/, so the
chart can't drift from the manifests the smoke test runs.
"""
import json
import pathlib
import re
import sys

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
CHART = ROOT / "charts" / "agent-identity-lab"
RENDERED = ROOT / "charts" / "rendered" / "default.yaml"
K8S = ROOT / "deploy" / "kubernetes"
sys.path.insert(0, str(ROOT / "scripts"))
from chart_digest import digest  # noqa: E402


def objects(text):
    return [d for d in yaml.safe_load_all(text) if d]


def key(obj):
    return obj["kind"], obj["metadata"]["name"]


RENDER = objects(RENDERED.read_text())
CHART_TESTS = {o["metadata"]["name"]: o for o in RENDER
               if o.get("metadata", {}).get("annotations", {}).get("helm.sh/hook") == "test"}
CHART_OBJECTS = {key(o): o for o in RENDER if o["metadata"]["name"] not in CHART_TESTS}
LISTED = re.findall(r"^\s+-\s+(\S+\.yaml)\s*$", (K8S / "kustomization.yaml").read_text(), re.M)
PLAIN = {key(o): o for f in LISTED for o in objects((K8S / f).read_text())}


def test_render_is_current():
    header = RENDERED.read_text().splitlines()[0]
    assert header.endswith(digest()), "chart changed: run scripts/render_chart.sh"


def test_chart_holds_the_plain_manifests_and_the_jwks_configmap():
    assert set(CHART_OBJECTS) == set(PLAIN) | {("ConfigMap", "cluster-jwks")}


@pytest.mark.parametrize("k", sorted(PLAIN), ids=lambda k: f"{k[0]}/{k[1]}")
def test_each_object_matches_its_plain_manifest(k):
    assert CHART_OBJECTS[k] == PLAIN[k]


def test_configmap_carries_the_sample_jwks_only():
    cm = CHART_OBJECTS[("ConfigMap", "cluster-jwks")]
    jwks = json.loads(cm["data"]["jwks.json"])
    assert jwks == json.loads((CHART / "ci" / "sample-jwks.json").read_text())
    assert all("d" not in k for k in jwks["keys"])
    assert jwks["keys"][0]["kid"].startswith("sample-")


@pytest.mark.parametrize("agent", ["researcher", "writer"])
def test_helm_test_pods_are_the_agent_jobs(agent):
    pod = CHART_TESTS[f"lab-test-{agent}"]
    job = objects((K8S / f"{agent}-job.yaml").read_text())[0]
    template = job["spec"]["template"]
    assert pod["metadata"]["labels"] == template["metadata"]["labels"]
    expected = json.loads(json.dumps(template["spec"]).replace("__HANDOFF__", "short-lived-tokens"))
    assert pod["spec"] == expected
    assert pod["metadata"]["annotations"]["helm.sh/hook-weight"] == ("0" if agent == "researcher" else "1")


SCHEMA = json.loads((CHART / "values.schema.json").read_text())
VALUES = yaml.safe_load((CHART / "values.yaml").read_text())


def walk(schema, path="values"):
    yield path, schema
    for name, sub in schema.get("properties", {}).items():
        yield from walk(sub, f"{path}.{name}")


def test_schema_refuses_unknown_keys_everywhere():
    for path, node in walk(SCHEMA):
        if node.get("type") == "object":
            assert node.get("additionalProperties") is False, path
            assert set(node.get("required", [])) == set(node["properties"]), path


def test_schema_and_values_have_the_same_keys():
    def keys(d, p=""):
        return {p + k for k in d} | {x for k, v in d.items() if isinstance(v, dict)
                                     for x in keys(v, p + k + ".")}
    def schema_keys(s, p=""):
        return {p + k for k in s.get("properties", {})} | {
            x for k, v in s.get("properties", {}).items() if v.get("type") == "object"
            for x in schema_keys(v, p + k + ".")}
    assert keys(VALUES) == schema_keys(SCHEMA)


def test_handoff_pattern_is_the_doc_id_pattern():
    from toolserver.tools import DOC_ID_PATTERN
    pattern = SCHEMA["properties"]["demo"]["properties"]["handoff"]["pattern"]
    one = DOC_ID_PATTERN.pattern
    assert pattern == f"^{one}(,{one})*$"
    assert re.fullmatch(pattern, VALUES["demo"]["handoff"])


def test_token_lifetime_bounds_match_issuer_and_admission():
    from issuer.cluster import MAX_TOKEN_LIFETIME
    bounds = SCHEMA["properties"]["identityToken"]["properties"]["expirationSeconds"]
    assert (bounds["minimum"], bounds["maximum"]) == (600, MAX_TOKEN_LIFETIME)


def test_jwks_is_required_and_checked_in_the_template():
    text = (CHART / "templates" / "cluster-jwks.yaml").read_text()
    assert "required" in text and 'hasKey . "d"' in text and "holds no keys" in text
    assert VALUES["cluster"]["jwks"] == ""
