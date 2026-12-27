"""A model that answers the measured set, right or wrong, by the case it is shown."""
import json

from swirlagent import loop, score
from swirlagent.model import ModelError, Reply, ToolCall

CASES = {c.name: c for c in score.load_cases()}
_BY_PACKET = {loop.compact(loop.wrap_untrusted(c.packet)): c for c in CASES.values()}


def answer(verdict="real", severity="urgent", mode="stay", actions=()):
    return {"verdict": verdict, "severity": severity, "summary": "s", "reasons": ["r"], "mode": mode, "actions": list(actions)}


def right(case):
    """The answer that meets every condition of the case."""
    verdict = case.expect["verdict"][0]
    path = case.expect.get("action")
    return answer(verdict, actions=[{**path, "minutes": 30, "reason": "r"}] if path else [])


def outcome(ans=None, steps=1, why=""):
    return loop.Outcome(ans is not None, why, ans, steps)


class Knows:
    """Answers right, but where `wrong(case, nth)` gives another answer; an exception in its place is raised. `asked` is the
    case of every call, `tools` what the last call offered beside `finish`."""
    context_tokens = 32768

    def __init__(self, wrong=lambda case, nth: None):
        self.wrong, self.asked, self.tools = wrong, [], None

    def chat(self, messages, tools, *, max_tokens, json_schema=None, timeout=None):
        case = _BY_PACKET[messages[1]["text"].split("The packet (JSON):\n", 1)[1]]
        self.asked.append(case.name)
        self.tools, self.schema, self.system = tools, json_schema, messages[0]["text"]
        got = self.wrong(case, self.asked.count(case.name))
        if isinstance(got, Exception):
            raise got
        return Reply("", [ToolCall("f", "finish", right(case) if got is None else got)], {"input": 10, "output": 2})


def silent(*_):
    return ModelError("the model did not answer in time")


def body(channel, tool="report", kind="score"):
    return [json.loads(a["body"]) for a in channel.told(tool) if a["kind"] == kind]
