"""Operator CLI for agent governance: mint an agent passport to hand to a trusted AI agent / partner automation.

    fortress agent passport <agent-id> [days]

The passport is an HMAC signed with the deployment's key (SERVER_SECRET must match the running gateway), so run
this with the same SERVER_SECRET. The agent then sends the printed token in the AGENT_PASSPORT_HEADER
(default: X-Fortress-Agent). Validity defaults to 30 days."""
import sys


def main(argv):
    if len(argv) < 2 or argv[0] != "passport":
        sys.stderr.write("usage: fortress agent passport <agent-id> [days]\n")
        return 2
    from fortress import agents
    agent_id = argv[1]
    try:
        days = int(argv[2]) if len(argv) > 2 else 30
        token = agents.mint_passport(agent_id, max(1, days) * 86400)
    except ValueError as e:
        sys.stderr.write("error: %s\n" % e)
        return 2
    sys.stdout.write(token + "\n")
    return 0
