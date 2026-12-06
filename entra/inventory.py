"""The agent inventory (inventory/agents.yaml) and its rules (Identity Lab v2, D31).

One entry per agent: who owns it, who sponsors it, its risk tier, the tools it
may call, the upstream subject its blueprint trusts, and its Entra ids. The
simulated tenant and the tool server's token profile are built from it, and
tests check it against the Cedar policy, so the three can't drift apart.
"""

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from toolserver import policy

INVENTORY_FILE = Path(__file__).resolve().parent.parent / "inventory" / "agents.yaml"
STATUSES = ("active", "retired")
RISK_TIERS = ("low", "medium", "high")
_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_TEXT = ("name", "status", "purpose", "owner", "sponsor", "risk_tier", "upstream_subject")
_IDS = ("blueprint_id", "blueprint_principal_id", "agent_identity_id", "agent_principal_id")
FIELDS = frozenset((*_TEXT, *_IDS, "allowed_tools"))


class InventoryError(ValueError):
    pass


@dataclass(frozen=True)
class InventoryAgent:
    name: str
    status: str
    purpose: str
    owner: str
    sponsor: str
    risk_tier: str
    allowed_tools: tuple[str, ...]
    upstream_subject: str
    blueprint_id: str
    blueprint_principal_id: str
    agent_identity_id: str
    agent_principal_id: str

    @property
    def active(self) -> bool:
        return self.status == "active"


@dataclass(frozen=True)
class Inventory:
    tenant_id: str
    agents: tuple[InventoryAgent, ...]

    def agent(self, name: str) -> InventoryAgent:
        return next(a for a in self.agents if a.name == name)


def _entry(raw, index: int) -> InventoryAgent:
    where = f"agent #{index + 1}"
    if not isinstance(raw, dict):
        raise InventoryError(f"{where} must be a mapping")
    extra = set(raw) - FIELDS
    if extra:
        raise InventoryError(f"{where}: unknown field(s) {sorted(extra)}")
    missing = FIELDS - set(raw)
    if missing:
        raise InventoryError(f"{where}: missing field(s) {sorted(missing)}")
    for key in _TEXT:
        if not isinstance(raw[key], str) or not raw[key].strip():
            raise InventoryError(f"{where}: {key} must be a non-empty string")
    if not _NAME.fullmatch(raw["name"]):
        raise InventoryError(f"{where}: name must be lowercase letters, digits, - or _")
    if raw["status"] not in STATUSES:
        raise InventoryError(f"{where}: status must be one of {STATUSES}")
    if raw["risk_tier"] not in RISK_TIERS:
        raise InventoryError(f"{where}: risk_tier must be one of {RISK_TIERS}")
    for key in _IDS:
        if not isinstance(raw[key], str) or not _GUID.fullmatch(raw[key]):
            raise InventoryError(f"{where}: {key} must be a lowercase GUID")
    tools = raw["allowed_tools"]
    if not isinstance(tools, list) or not tools:
        raise InventoryError(f"{where}: allowed_tools must be a non-empty list")
    for tool in tools:
        if tool not in policy.TOOLS:
            raise InventoryError(f"{where}: unknown tool {tool!r}")
    return InventoryAgent(**{**raw, "allowed_tools": tuple(tools)})


def parse_inventory(text: str) -> Inventory:
    try:
        data = yaml.safe_load(text)  # safe_load: YAML tags never build objects
    except yaml.YAMLError as exc:
        raise InventoryError(f"not valid YAML: {exc}") from exc
    if not isinstance(data, dict) or set(data) != {"tenant_id", "agents"}:
        raise InventoryError("inventory must hold exactly tenant_id and agents")
    if not isinstance(data["tenant_id"], str) or not _GUID.fullmatch(data["tenant_id"]):
        raise InventoryError("tenant_id must be a lowercase GUID")
    if not isinstance(data["agents"], list) or not data["agents"]:
        raise InventoryError("agents must be a non-empty list")
    agents = tuple(_entry(raw, i) for i, raw in enumerate(data["agents"]))
    for key in ("name", "upstream_subject", *_IDS):
        values = [getattr(a, key) for a in agents]
        if len(values) != len(set(values)):
            raise InventoryError(f"duplicate {key} in inventory")
    ids = [getattr(a, k) for a in agents for k in _IDS]
    if len(ids) != len(set(ids)):
        raise InventoryError("duplicate id across fields in inventory")
    return Inventory(data["tenant_id"], agents)


def load_inventory(path: Path = INVENTORY_FILE) -> Inventory:
    return parse_inventory(path.read_text(encoding="utf-8"))
