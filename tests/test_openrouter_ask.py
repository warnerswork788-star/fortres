"""tools/openrouter_ask.py against a fake OpenRouter (no key, no network): the answer is read out of the response,
and every failure becomes one readable message instead of a stack trace."""
import json
import os
import sys

import pytest

pytest.importorskip("openrouter")
import httpx  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import openrouter_ask as OA  # noqa: E402


def response(text="Hello from the model.", status="completed", model="google/gemma-4-31b-it:free"):
    return {"id": "resp_1", "object": "response", "created_at": 1700000000, "model": model, "status": status,
            "output": [{"type": "message", "id": "msg_1", "role": "assistant", "status": "completed",
                        "content": [{"type": "output_text", "text": text, "annotations": []}]}],
            "error": None, "incomplete_details": None, "tools": [], "tool_choice": "auto", "parallel_tool_calls": True,
            "temperature": None, "top_p": None, "metadata": {}, "instructions": None, "completed_at": 1700000001,
            "frequency_penalty": 0, "presence_penalty": 0}


def fake(handler):
    seen = []

    def wrapped(request):
        seen.append(request)
        return handler(request)
    return httpx.Client(transport=httpx.MockTransport(wrapped)), seen


def test_answer_read_from_the_response():
    client, seen = fake(lambda r: httpx.Response(200, json=response()))
    text, used = OA.ask("Say hello.", "openrouter/free", "test-key", client=client, retry_s=0)
    assert text == "Hello from the model." and used == "google/gemma-4-31b-it:free"
    req = seen[0]
    assert req.url == "https://openrouter.ai/api/v1/responses"
    assert req.headers["authorization"] == "Bearer test-key"
    body = json.loads(req.content)
    assert body["model"] == "openrouter/free" and body["input"] == "Say hello."


@pytest.mark.parametrize("status,words", [(401, "not accepted"), (402, "no credit"), (404, "no such model"),
                                          (429, "rate limited"), (503, "no provider")])
def test_http_errors_become_readable(status, words):
    err = {"error": {"code": status, "message": "upstream says no"}}
    client, _ = fake(lambda r: httpx.Response(status, json=err))
    with pytest.raises(RuntimeError) as e:
        OA.ask("q", "m", "k", client=client, retry_s=0)
    assert str(status) in str(e.value) and words in str(e.value)


def test_network_failure_is_readable():
    def down(request):
        raise httpx.ConnectError("connection refused")
    client, _ = fake(down)
    with pytest.raises(RuntimeError, match="OpenRouter"):
        OA.ask("q", "m", "k", client=client, retry_s=0)


@pytest.mark.parametrize("body,words", [(response(status="failed"), "did not finish"),
                                        (response(text="  "), "empty answer")])
def test_unfinished_or_empty_answers_refused(body, words):
    client, _ = fake(lambda r: httpx.Response(200, json=body))
    with pytest.raises(RuntimeError, match=words):
        OA.ask("q", "m", "k", client=client, retry_s=0)


def test_missing_key_explains_where_to_get_one(monkeypatch, capsys):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    with pytest.raises(SystemExit) as e:
        OA.main(["hello"])
    assert e.value.code == 2 and "https://openrouter.ai/keys" in capsys.readouterr().err


def test_attached_files(tmp_path, capsys):
    f = tmp_path / "a.py"
    f.write_text("x = 1\n")
    text = OA.build_input("Review it.", [str(f)])
    assert "x = 1" in text and text.endswith("Review it.")
    big = tmp_path / "big.txt"
    big.write_bytes(b"a" * (OA.MAX_FILE_BYTES + 1))
    for bad in (str(big), str(tmp_path / "missing.py")):
        with pytest.raises(SystemExit) as e:
            OA.build_input("q", [bad])
        assert e.value.code == 2


def test_server_errors_retried_briefly():
    calls = []

    def flaky(request):
        calls.append(1)
        return httpx.Response(502, json={"error": {"code": 502, "message": "bad gateway"}}) if len(calls) == 1 \
            else httpx.Response(200, json=response())
    client, _ = fake(flaky)
    assert OA.ask("q", "m", "k", client=client, retry_s=5)[0] == "Hello from the model." and len(calls) == 2


def test_unreadable_answer_says_so():
    client, _ = fake(lambda r: httpx.Response(200, json={"id": "resp_1"}))
    with pytest.raises(RuntimeError, match="not in the form"):
        OA.ask("q", "m", "k", client=client, retry_s=0)


def test_fallback_models_sent_as_a_list():
    client, seen = fake(lambda r: httpx.Response(200, json=response()))
    OA.ask("q", ["a/one:free", "b/two:free"], "k", client=client, retry_s=0, instructions="Be brief.")
    body = json.loads(seen[0].content)
    assert body["models"] == ["a/one:free", "b/two:free"] and "model" not in body
    assert body["instructions"] == "Be brief."


def test_free_models_listed_from_the_catalog():
    catalog = {"data": [
        {"id": "x/free:free", "pricing": {"prompt": "0", "completion": "0"},
         "architecture": {"output_modalities": ["text"]}},
        {"id": "x/paid", "pricing": {"prompt": "0.000001", "completion": "0.000002"}},
        {"id": "x/image-free", "pricing": {"prompt": "0", "completion": "0"},
         "architecture": {"output_modalities": ["image"]}},
        {"id": "x/odd", "pricing": {"prompt": "n/a"}},
        {"id": "x/music", "pricing": {"prompt": "0", "completion": "0"},
         "architecture": {"output_modalities": ["text", "audio"]}},
    ]}
    client, seen = fake(lambda r: httpx.Response(200, json=catalog))
    assert OA.free_models(client=client) == ["x/free:free"]
    assert seen[0].url == "https://openrouter.ai/api/v1/models"
    down, _ = fake(lambda r: httpx.Response(500, text="oops"))
    with pytest.raises(RuntimeError, match="could not list"):
        OA.free_models(client=down)


def test_long_fallback_lists_go_three_at_a_time():
    bodies = []

    def handler(request):
        bodies.append(json.loads(request.content))
        if len(bodies) == 1:
            return httpx.Response(429, json={"error": {"code": 429, "message": "busy"}})
        return httpx.Response(200, json=response())
    client, _ = fake(handler)
    six = ["m/%d:free" % i for i in range(6)]
    assert OA.ask("q", six, "k", client=client, retry_s=0)[0] == "Hello from the model."
    assert [b["models"] for b in bodies] == [six[:3], six[3:]]


def test_a_refused_key_is_not_retried_on_other_models():
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(401, json={"error": {"code": 401, "message": "bad key"}})
    client, _ = fake(handler)
    with pytest.raises(OA.AskError) as e:
        OA.ask("q", ["m/%d" % i for i in range(6)], "k", client=client, retry_s=0)
    assert e.value.status == 401 and len(calls) == 1
