"""The console's request guard (swirlgate/web/bodyguard.py) and the form parser behind it.

Input: the raw path on the first line, one `name: value` header a line, an empty line, the body.

Expected: the guard refuses with 400, 413 or 415, or hands the request on. It raises nothing. What it hands on must be what
its module text promises: the parser reads no multipart body and no form with a raw `;`, and the body is unchanged."""
from __future__ import annotations

from urllib.parse import unquote

from python_multipart.multipart import parse_options_header
from starlette.requests import Request

from swirlgate.web.bodyguard import BodyGuard

MAX_BODY = 2048             # low, so that inputs reach it


def _drive(coroutine) -> None:
    """Run a coroutine that never has to wait: everything it awaits here answers at once."""
    try:
        coroutine.send(None)
    except StopIteration:
        return
    raise AssertionError("the guard waited for something nobody sends")


def fuzz_one(data: bytes) -> None:
    head, _, body = data.partition(b"\n\n")
    path, *lines = head.split(b"\n")
    pairs = [line.partition(b":") for line in lines]
    headers = [(name.lower(), value.strip(b" \t")) for name, _, value in pairs]
    half = len(body) // 2
    waiting = [{"type": "http.request", "body": body[:half], "more_body": True},
               {"type": "http.request", "body": body[half:], "more_body": False}]
    sent: list[dict] = []
    reached: list[bytes] = []

    async def receive() -> dict:
        return waiting.pop(0) if waiting else {"type": "http.disconnect"}

    async def send(message: dict) -> None:
        sent.append(message)

    async def app(scope, receive, send) -> None:
        request = Request(scope, receive)
        got = await request.body()
        reached.append(got)
        assert "\x00" not in scope["path"]
        assert sum(name == b"range" for name, _ in scope["headers"]) <= 1
        assert not any(name == b"range" and b"," in value for name, value in scope["headers"])
        kind, _ = parse_options_header(request.headers.get("content-type"))
        assert not kind.startswith(b"multipart/"), "a multipart body reached the parser"
        if kind == b"application/x-www-form-urlencoded":
            assert b";" not in got, "a form with a raw ';' reached the parser"
        await request.form()

    scope = {"type": "http", "method": "POST", "path": unquote(path.decode("latin-1")), "raw_path": path,
             "query_string": b"", "headers": headers}
    _drive(BodyGuard(app, max_body=MAX_BODY)(scope, receive, send))
    if reached:
        assert reached == [body] and len(body) <= MAX_BODY and not sent
    else:
        assert [m["type"] for m in sent] == ["http.response.start", "http.response.body"]
        assert sent[0]["status"] in (400, 413, 415)


if __name__ == "__main__":
    from fuzz import engine
    engine.run("request_guard")
