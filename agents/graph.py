"""A two-node LangGraph loop: the model picks a tool call, the client makes it.

`model` -> (call chosen?) -> `tools` -> `model` ... -> END. Each agent runs its
own graph with its own client, so each call carries that agent's own token.
"""

import operator
from dataclasses import dataclass
from typing import Annotated, Any, TypedDict

from langgraph.graph import END, START, StateGraph

from agents.client import ToolOutcome


@dataclass(frozen=True)
class Step:
    args: dict
    outcome: ToolOutcome


class State(TypedDict):
    task: str
    messages: Annotated[list, operator.add]
    pending: Any
    steps: int


def build_graph(model, client, max_steps: int = 10):
    def think(state: State) -> dict:
        if state["steps"] >= max_steps:
            return {"pending": None}
        return {"pending": model.next(state["messages"], state["task"])}

    def act(state: State) -> dict:
        tool, args = state["pending"]
        outcome = client.call(tool, args)
        return {"messages": [Step(args, outcome)], "pending": None, "steps": state["steps"] + 1}

    graph = StateGraph(State)
    graph.add_node("model", think)
    graph.add_node("tools", act)
    graph.add_edge(START, "model")
    graph.add_conditional_edges("model", lambda s: "tools" if s["pending"] else END,
                                ["tools", END])
    graph.add_edge("tools", "model")
    return graph.compile()


def run_agent(model, client, task: str, max_steps: int = 10) -> list[ToolOutcome]:
    graph = build_graph(model, client, max_steps)
    final = graph.invoke({"task": task, "messages": [], "pending": None, "steps": 0},
                         {"recursion_limit": 2 * max_steps + 5})
    return [step.outcome for step in final["messages"]]
