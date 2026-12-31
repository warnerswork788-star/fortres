"""Fortress: store base class, exceptions and key prefixes. Part of the fortress package; see fortress_app.py."""
from __future__ import annotations

class StoreDown(Exception):
    """Raised for any backend failure, so 'fail open' can never cover logic bugs."""

class StoreBase:
    async def multi(self, ops):
        """ops: ("x", key) exists->bool | ("g", key) value->int | ("i", key, ttl, amount) incr->int.
        Fast stores override this to answer everything in ONE transaction / round trip."""
        out = []
        for op in ops:
            if op[0] == "x":
                out.append(await self.exists(op[1]))
            elif op[0] == "g":
                out.append(await self.get(op[1]))
            else:
                out.append(await self.incr(op[1], op[2], op[3]))
        return out


PROTECTED_PREFIXES = ("ban:", "used:", "st:", "rev:", "acl:",       # bans, replay marks, strikes, revocations
                      "totp:", "dpop:", "oidc:n:", "wa:sc:")       # MFA/DPoP/OIDC replay marks, key bindings,
# WebAuthn sign counts: evicted last. (v31 left these out, and as the shortest-lived keys they went FIRST, so a
# flood of fresh counters could reopen a TOTP/DPoP/OIDC replay window or reset a sign count.)
