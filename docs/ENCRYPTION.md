# Envelope encryption (AES-256-GCM + RSA-4096-OAEP)

Fortress can encrypt data so that **only the holder of an RSA private key can read it**. The strength is in the
key sizes and a correct construction, not in "layering":

- **AES-256-GCM** encrypts the data (a 2^256 keyspace — infeasible to brute-force by any classical computer, and
  GCM authenticates it so any tamper is rejected on decrypt).
- **RSA-OAEP (SHA-256)** wraps the one-time 256-bit data key. Fortress normally holds **only the public key** and
  can encrypt but not decrypt; the private key stays **offline** (or in a KMS/HSM). A stolen host yields
  ciphertext only.

`fortress/envelope.py` uses the audited `cryptography` library — no hand-rolled crypto. RSA keys below 3072 bits
are refused (4096 recommended, the `generate_keypair` default).

## Set up an offline keypair
```python
from fortress import envelope
pub, priv = envelope.generate_keypair(bits=4096, password="…")   # keep priv OFFLINE; deploy only pub
```

## Encrypt evidence / audit exports to a recipient
```sh
python -m tools.evidence_bundle build --out evidence.json
python -m tools.evidence_bundle seal evidence.json --to recipient.pub --out evidence.enc   # opaque
# later, on the private-key holder's machine (NOT the server):
python -m tools.evidence_bundle open evidence.enc --key recipient.key --out evidence.json
```

## Honest limits
- Crypto is broken by **stealing the private key or an implementation bug**, never by brute-forcing AES-256 /
  RSA-4096. Guard the private key: keep it offline or in Vault/HSM, and rotate (carry multiple public keys,
  encrypt to the newest, keep old key-ids openable).
- **Quantum:** a large quantum computer would threaten RSA (Shor's algorithm); AES-256 stays safe (Grover only
  halves it to 128-bit effective). A post-quantum key-wrap (ML-KEM) can be added if that is in your threat model.
