"""Ask an AI model a question through OpenRouter (https://openrouter.ai), optionally about files from this project.

Setup (once):
    pip install --require-hashes -r requirements-ai.lock
    export OPENROUTER_API_KEY=...        # create one at https://openrouter.ai/keys; never commit it

Examples:
    python tools/openrouter_ask.py "Say hello in one sentence."
    python tools/openrouter_ask.py --model ~deepseek/deepseek-flash-latest \\
        --file fortress/middleware.py "Review this request gate for ways an attacker could get past it."
    python tools/openrouter_ask.py --model google/gemma-4-31b-it:free --model openrouter/free "..."   # with a fallback
    python tools/openrouter_ask.py --list-free            # the models that cost nothing right now

The default model, openrouter/free, sends the request to one of OpenRouter's free models, so it costs nothing (free
models have daily limits). Any model slug from https://openrouter.ai/models works with --model; most are paid.
Files you attach are sent to OpenRouter and the model's provider; free models may keep what they are sent.

Exit codes: 0 answered, 1 the request failed, 2 bad usage (no key, unreadable file)."""
import argparse
import os
import sys

DEFAULT_MODEL = "openrouter/free"
MAX_FILE_BYTES = 400_000          # per attached file: keeps a request well inside the models' context windows
KEYS_PAGE = "https://openrouter.ai/keys"

# What each HTTP status from OpenRouter means for you, and what to do about it.
STATUS_HELP = {
    400: "the request was refused as invalid (check the model slug and the question)",
    401: "the API key was not accepted: check OPENROUTER_API_KEY, or create a new key at " + KEYS_PAGE,
    402: "the account has no credit for this model: add credit, or use a free model (--model openrouter/free)",
    403: "the request was refused (the model's moderation may have flagged the input)",
    404: "no such model: pick a slug listed at https://openrouter.ai/models",
    408: "the request timed out: try again",
    413: "the request is too large: attach fewer or smaller files",
    429: "rate limited (free models allow a limited number of requests a minute and a day): wait and try again",
    502: "the model's provider failed or returned an invalid answer: try again, or another model",
    503: "no provider is available for this model right now: try again later, or another model",
}


def fail(message, code=1):
    print("Error: " + message, file=sys.stderr)
    sys.exit(code)


def build_input(question, paths):
    parts = []
    for path in paths:
        try:
            with open(path, "rb") as f:
                data = f.read(MAX_FILE_BYTES + 1)
        except OSError as e:
            fail("cannot read %s: %s" % (path, e.strerror), 2)
        if len(data) > MAX_FILE_BYTES:
            fail("%s is larger than %d bytes; attach a smaller file" % (path, MAX_FILE_BYTES), 2)
        parts.append("File %s:\n```\n%s\n```" % (path, data.decode("utf-8", "replace")))
    parts.append(question)
    return "\n\n".join(parts)


MAX_FALLBACKS = 3            # OpenRouter takes at most 3 models per request; a longer list is tried 3 at a time


class AskError(RuntimeError):
    """A failed request; status is the HTTP status from OpenRouter, or None when there was none."""
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def ask(question, model=DEFAULT_MODEL, api_key=None, client=None, timeout_s=120, retry_s=30, instructions=None):
    """Send one request; return (answer text, the model that answered). Raises AskError (a RuntimeError) with a
    readable message. model is one slug, or a list in order of preference: OpenRouter tries the next one when a model
    is down, rate limited or refuses (https://openrouter.ai/docs/guides/routing/model-fallbacks); a list longer than
    MAX_FALLBACKS is tried in groups, the next group only if the one before could not answer.
    Server errors (5xx) and dropped connections are retried for up to retry_s seconds (0: not at all); the SDK's own
    default keeps retrying for an hour, which looks like a hang from the command line."""
    chosen = [model] if isinstance(model, str) else list(model)
    if not chosen:
        raise AskError("no model given")
    groups = [chosen[i:i + MAX_FALLBACKS] for i in range(0, len(chosen), MAX_FALLBACKS)]
    for n, group in enumerate(groups):
        try:
            return _ask_group(question, group, api_key, client, timeout_s, retry_s, instructions)
        except AskError as e:
            # the next group may answer when these models were busy, down, gone or gave nothing back
            if n + 1 == len(groups) or not (e.status in (404, 408, 429) or e.status is None or e.status >= 500):
                raise


def _ask_group(question, chosen, api_key, client, timeout_s, retry_s, instructions):
    from openrouter import OpenRouter, errors, utils

    retries = utils.RetryConfig("backoff", utils.BackoffStrategy(500, 5000, 1.5, retry_s * 1000), True) \
        if retry_s > 0 else utils.RetryConfig("none", utils.BackoffStrategy(0, 0, 1, 0), False)
    kw = {"model": chosen[0]} if len(chosen) == 1 else {"models": chosen}
    if instructions:
        kw["instructions"] = instructions
    try:
        with OpenRouter(api_key=api_key, x_open_router_title="Fortress", timeout_ms=timeout_s * 1000,
                        retry_config=retries, client=client) as sdk:
            response = sdk.responses.send(input=question, **kw)
    except errors.ResponseValidationError as e:
        raise AskError("OpenRouter's answer was not in the form this SDK expects (pip install -U openrouter "
                       "may help).\n  Details: %s" % e.message.splitlines()[0], 200) from e
    except errors.OpenRouterError as e:
        detail = STATUS_HELP.get(e.status_code, "the request failed")
        raise AskError("OpenRouter answered %d: %s.\n  Details: %s" % (e.status_code, detail, e.message),
                       e.status_code) from e
    except errors.NoResponseError as e:
        raise AskError("no answer from OpenRouter (%s): check your network connection" % e.message) from e
    except Exception as e:  # network errors from the HTTP library underneath (timeouts, refused connections)
        if type(e).__module__.split(".")[0] in ("httpx", "httpcore"):
            raise AskError("could not reach OpenRouter: %s" % (e or type(e).__name__)) from e
        raise

    if response.status != "completed":
        why = response.error.message if getattr(response, "error", None) else "it ended as %s" % response.status
        raise AskError("the model did not finish: %s" % why)
    text = "".join(part.text for item in response.output if item.type == "message"
                   for part in item.content if part.type == "output_text")
    if not text.strip():
        raise AskError("the model returned an empty answer (response %s): try again" % response.id)
    return text, getattr(response, "model", None) or chosen[0]


def free_models(client=None, timeout_s=30):
    """Slugs of the text models OpenRouter currently offers at no cost (they change often). No key needed."""
    import httpx
    own = client is None
    client = client or httpx.Client(timeout=timeout_s)
    try:
        r = client.get("https://openrouter.ai/api/v1/models")
        r.raise_for_status()
        models = r.json().get("data", [])
    except (httpx.HTTPError, ValueError) as e:
        raise RuntimeError("could not list OpenRouter's models: %s" % e) from e
    finally:
        if own:
            client.close()

    def free(m):
        p = m.get("pricing") or {}
        try:
            return float(p.get("prompt", 1)) == 0 and float(p.get("completion", 1)) == 0
        except (TypeError, ValueError):
            return False
    def text_only(m):          # chat models: not music, image or speech models that also print some text
        return (m.get("architecture") or {}).get("output_modalities", ["text"]) == ["text"]
    return [m["id"] for m in models if m.get("id") and free(m) and text_only(m)]


def main(argv=None):
    ap = argparse.ArgumentParser(description="Ask an AI model a question through OpenRouter.")
    ap.add_argument("question", nargs="?", help="what to ask")
    ap.add_argument("--model", action="append", metavar="SLUG",
                    help="model slug; repeat it to give fallbacks in order of preference (default: %s, free)"
                    % DEFAULT_MODEL)
    ap.add_argument("--list-free", action="store_true", help="list the models that are free right now, and stop")
    ap.add_argument("--file", action="append", default=[], metavar="PATH",
                    help="attach a file's contents to the question (repeatable)")
    ap.add_argument("--timeout", type=int, default=120, help="seconds to wait for the answer (default: %(default)s)")
    args = ap.parse_args(argv)
    if args.list_free:
        try:
            print("\n".join(free_models()))
        except RuntimeError as e:
            fail(str(e))
        return
    if not args.question:
        ap.error("give a question (or --list-free)")

    key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not key:
        fail("OPENROUTER_API_KEY is not set. Create a key at %s, then run:\n"
             "  export OPENROUTER_API_KEY=your-key\n"
             "Keep it out of files you commit." % KEYS_PAGE, 2)
    try:
        import openrouter  # noqa: F401
    except ImportError:
        fail("the OpenRouter SDK is not installed: pip install --require-hashes -r requirements-ai.lock", 2)

    try:
        text, used = ask(build_input(args.question, args.file), args.model or DEFAULT_MODEL, key, timeout_s=args.timeout)
    except RuntimeError as e:
        fail(str(e))
    print(text)
    print("\n(answered by %s)" % used, file=sys.stderr)


if __name__ == "__main__":
    main()
