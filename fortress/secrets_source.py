"""Where Fortress's secrets come from.

By default every secret is read from an environment variable (``env`` provider) -- unchanged behaviour. For
deployments that keep secrets out of the environment, set ``SECRETS_PROVIDER``:

- ``file``  -- read a JSON object of name->value from ``SECRETS_FILE``. This is the universal cloud-native path:
              a HashiCorp Vault Agent sidecar, a Secrets Store CSI driver (AWS Secrets Manager / GCP Secret
              Manager / Azure Key Vault), or a plain Kubernetes secret can all render a file, with **no SDK**.
- ``vault`` -- fetch a HashiCorp Vault KV secret over the HTTP API (``VAULT_ADDR`` + ``VAULT_TOKEN`` +
              ``VAULT_PATH``, e.g. ``secret/data/fortress`` for KV v2). Uses httpx, no Vault SDK.

A name not present in the chosen backend falls back to the environment, so non-secret configuration can stay in
env while secrets come from the vault. Resolution happens once at startup (caching the backend map); a backend
that is configured but unreachable/empty makes the process **fail to start** rather than silently run keyless.
"""
import json
import os
import sys

PROVIDER = os.getenv("SECRETS_PROVIDER", "env").strip().lower()
_cache = None   # loaded backend map (file/vault), or {} for env


def _load():
    global _cache
    if _cache is not None:
        return _cache
    if PROVIDER == "env":
        _cache = {}
    elif PROVIDER == "file":
        path = os.getenv("SECRETS_FILE", "").strip()
        if not path:
            sys.exit("SECRETS_PROVIDER=file needs SECRETS_FILE (a JSON object of secret name -> value).")
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("SECRETS_FILE must contain a JSON object")
        except FileNotFoundError:
            sys.exit("SECRETS_FILE %r does not exist." % path)
        except ValueError as e:
            sys.exit("SECRETS_FILE %r is invalid: %s" % (path, e))
        _cache = {str(k): "" if v is None else str(v) for k, v in data.items()}
    elif PROVIDER == "vault":
        _cache = _load_vault()
    else:
        sys.exit("SECRETS_PROVIDER must be 'env', 'file' or 'vault'.")
    return _cache


def _load_vault():
    import httpx
    addr = os.getenv("VAULT_ADDR", "").strip().rstrip("/")
    token = os.getenv("VAULT_TOKEN", "").strip()
    path = os.getenv("VAULT_PATH", "").strip().lstrip("/")
    if not (addr and token and path):
        sys.exit("SECRETS_PROVIDER=vault needs VAULT_ADDR, VAULT_TOKEN and VAULT_PATH (e.g. secret/data/fortress).")
    try:
        with httpx.Client(timeout=10) as c:
            r = c.get("%s/v1/%s" % (addr, path), headers={"X-Vault-Token": token})
            r.raise_for_status()
            body = r.json()
    except Exception as e:   # noqa: BLE001 - surface a clear startup failure, do not run keyless
        sys.exit("Could not read secrets from Vault (%s): %s" % (type(e).__name__, e))
    data = body.get("data", {})
    inner = data.get("data")                    # KV v2 nests the secret under data.data; KV v1 is flat
    data = inner if isinstance(inner, dict) else data
    if not isinstance(data, dict) or not data:
        sys.exit("Vault path %r returned no secret data." % path)
    return {str(k): "" if v is None else str(v) for k, v in data.items()}


def resolve(name, default=""):
    """Return the secret `name` from the configured provider, falling back to the environment."""
    backend = _load()
    if name in backend:
        return backend[name]
    return os.getenv(name, default)


def provider():
    return PROVIDER
