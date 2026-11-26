import pytest

from toolserver.policy import AGENT_TOOLS, TOOLS, Decision, check


@pytest.mark.parametrize("agent,tool", [
    ("researcher", "search_docs"),
    ("researcher", "read_doc"),
    ("writer", "publish"),
])
def test_allowlisted_call_is_allowed(agent, tool):
    assert check(agent, tool) == Decision(True, "allowed")


def test_researcher_cannot_publish():
    assert check("researcher", "publish") == Decision(False, "tool_not_allowed")


def test_writer_cannot_read():
    assert check("writer", "read_doc") == Decision(False, "tool_not_allowed")


@pytest.mark.parametrize("agent", ["researcher", "writer"])
def test_unknown_tool_is_denied(agent):
    assert check(agent, "delete_everything") == Decision(False, "unknown_tool")


def test_unknown_agent_is_denied():
    assert check("intruder", "search_docs") == Decision(False, "unknown_agent")


def test_unknown_agent_and_unknown_tool_is_denied():
    assert check("intruder", "delete_everything").allowed is False


@pytest.mark.parametrize("agent", [None, "", 5, ["researcher"]])
def test_bad_agent_value_is_denied(agent):
    assert check(agent, "search_docs") == Decision(False, "unknown_agent")


@pytest.mark.parametrize("tool", [None, "", 5, ["publish"]])
def test_bad_tool_value_is_denied(tool):
    assert check("writer", tool) == Decision(False, "unknown_tool")


@pytest.mark.parametrize("tool", ["Publish", "publish ", " publish", "publish\n"])
def test_tool_match_is_exact(tool):
    assert check("writer", tool).allowed is False


def test_agent_match_is_exact():
    assert check("Researcher", "search_docs").allowed is False


def test_allowlists_only_name_known_tools():
    assert AGENT_TOOLS.keys() == {"researcher", "writer"}
    for agent, tools in AGENT_TOOLS.items():
        assert tools, agent
        assert tools <= TOOLS.keys(), agent


def test_tools_need_matching_scopes():
    assert TOOLS["search_docs"] == TOOLS["read_doc"] == "tools:read"
    assert TOOLS["publish"] == "tools:publish"


def test_policy_tables_are_read_only():
    with pytest.raises(TypeError):
        AGENT_TOOLS["intruder"] = frozenset({"publish"})
    with pytest.raises(TypeError):
        TOOLS["delete_everything"] = "tools:read"
    with pytest.raises(AttributeError):
        AGENT_TOOLS["researcher"].add("publish")
