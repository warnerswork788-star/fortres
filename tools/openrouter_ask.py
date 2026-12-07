"""Ask an AI model a question through OpenRouter (https://openrouter.ai), optionally about files from this project.

Setup (once):
    pip install -r requirements-ai.txt
    export OPENROUTER_API_KEY=...        # create one at https://openrouter.ai/keys; never commit it

Examples:
    python tools/openrouter_ask.py "Say hello in one sentence."
    python tools/openrouter_ask.py --model ~deepseek/deepseek-flash-latest \\
        --file fortress/middleware.py "Review this request gate for ways an attacker could get past it."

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


def ask(question, model=DEFAULT_MODEL, api_key=None, client=None, timeout_s=120, retry_s=30):
    """Send one request; return (answer text, the model that answered). Raises RuntimeError with a readable message.
    Server errors (5xx) and dropped connections are retried for up to retry_s seconds (0: not at all); the SDK's own
    default keeps retrying for an hour, which looks like a hang from the command line."""
    from openrouter import OpenRouter, errors, utils

    retries = utils.RetryConfig("backoff", utils.BackoffStrategy(500, 5000, 1.5, retry_s * 1000), True) \
        if retry_s > 0 else utils.RetryConfig("none", utils.BackoffStrategy(0, 0, 1, 0), False)
    try:
        with OpenRouter(api_key=api_key, x_open_router_title="Fortress", timeout_ms=timeout_s * 1000,
                        retry_config=retries, client=client) as sdk:
            response = sdk.responses.send(model=model, input=question)
    except errors.ResponseValidationError as e:
        raise RuntimeError("OpenRouter's answer was not in the form this SDK expects (pip install -U openrouter "
                           "may help).\n  Details: %s" % e.message.splitlines()[0]) from e
    except errors.OpenRouterError as e:
        detail = STATUS_HELP.get(e.status_code, "the request failed")
        raise RuntimeError("OpenRouter answered %d: %s.\n  Details: %s" % (e.status_code, detail, e.message)) from e
    except errors.NoResponseError as e:
        raise RuntimeError("no answer from OpenRouter (%s): check your network connection" % e.message) from e
    except Exception as e:  # network errors from the HTTP library underneath (timeouts, refused connections)
        if type(e).__module__.split(".")[0] in ("httpx", "httpcore"):
            raise RuntimeError("could not reach OpenRouter: %s" % (e or type(e).__name__)) from e
        raise

    if response.status != "completed":
        why = response.error.message if getattr(response, "error", None) else "it ended as %s" % response.status
        raise RuntimeError("the model did not finish: %s" % why)
    text = "".join(part.text for item in response.output if item.type == "message"
                   for part in item.content if part.type == "output_text")
    if not text.strip():
        raise RuntimeError("the model returned an empty answer (response %s): try again" % response.id)
    return text, getattr(response, "model", None) or model


def main(argv=None):
    ap = argparse.ArgumentParser(description="Ask an AI model a question through OpenRouter.")
    ap.add_argument("question", help="what to ask")
    ap.add_argument("--model", default=DEFAULT_MODEL, help="model slug (default: %(default)s, free)")
    ap.add_argument("--file", action="append", default=[], metavar="PATH",
                    help="attach a file's contents to the question (repeatable)")
    ap.add_argument("--timeout", type=int, default=120, help="seconds to wait for the answer (default: %(default)s)")
    args = ap.parse_args(argv)

    key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not key:
        fail("OPENROUTER_API_KEY is not set. Create a key at %s, then run:\n"
             "  export OPENROUTER_API_KEY=your-key\n"
             "Keep it out of files you commit." % KEYS_PAGE, 2)
    try:
        import openrouter  # noqa: F401
    except ImportError:
        fail("the OpenRouter SDK is not installed: pip install -r requirements-ai.txt", 2)

    try:
        text, used = ask(build_input(args.question, args.file), args.model, key, timeout_s=args.timeout)
    except RuntimeError as e:
        fail(str(e))
    print(text)
    print("\n(answered by %s)" % used, file=sys.stderr)


if __name__ == "__main__":
    main()
