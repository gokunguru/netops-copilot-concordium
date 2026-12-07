"""The agent's own key, and the proof that binds it to an accountable human on Concordium.

NetOps Copilot runs outside any chain. To be accountable it holds its own secp256k1 key (the
Ethereum key type), and the operator links that key to their verified Concordium account
through the CIS-8 external key registry. Anyone can then go from a signature made by the agent
to the key, from the key to the Concordium account (owner_of_key), and from the account to a
verified human, without the agent revealing who that human is.

The key file is created once, readable by its owner only, and must sit outside the state
directory: whoever can read it can speak as the agent.
"""

import json
import os
import secrets
import stat
from pathlib import Path

# CIS-8 names the key by a CAIP-2 namespace and a key type. The canonical bytes it signs bind
# them, with the Concordium account and the testnet or mainnet genesis, so a proof made for one
# account or network is not valid for another.
NAMESPACE = "eip155:1"
KEY_TYPE = "secp256k1-uncompressed"
PROOF_SCHEME = "ethereum-personal-sign"
CHALLENGE_PREFIX = "netops-copilot/challenge/v1:"


class IdentityError(Exception):
    pass


def _eth():
    try:
        from eth_account import Account
        from eth_account.messages import encode_defunct
        from eth_keys import keys
    except ImportError as exc:  # optional dependency
        raise IdentityError('the agent key needs eth-account: pip install netops-copilot-concordium') \
            from exc
    return Account, encode_defunct, keys


def key_file() -> Path:
    path = os.getenv("NETOPS_AGENT_KEY_FILE")
    if not path:
        raise IdentityError("set NETOPS_AGENT_KEY_FILE to the agent key file, outside the repo "
                            "and the state directory (e.g. ~/.config/netops-copilot/agent.key)")
    return Path(path).expanduser()


class AgentKey:
    """The secp256k1 key the agent signs with. Never printed, never sent anywhere."""

    def __init__(self, private_key: bytes) -> None:
        if len(private_key) != 32:
            raise IdentityError("the agent key must be 32 bytes")
        account, _, keys = _eth()
        self._key = private_key
        self._account = account.from_key(private_key)
        self._public = keys.PrivateKey(private_key).public_key

    @classmethod
    def create(cls, path: Path, state_dir: Path | None = None) -> "AgentKey":
        path = path.expanduser()
        if state_dir and path.resolve().is_relative_to(state_dir.resolve()):
            raise IdentityError(f"{path} is inside the state directory: put the key elsewhere")
        if path.exists():
            raise IdentityError(f"{path} already exists: the agent keeps one key, "
                                "a new key would need a new CIS-8 binding")
        path.parent.mkdir(parents=True, exist_ok=True)
        private_key = secrets.token_bytes(32)
        # Created 0600 in one step: the key is never readable by others, even briefly.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(private_key.hex() + "\n")
        return cls(private_key)

    @classmethod
    def load(cls, path: Path | None = None) -> "AgentKey":
        path = (path or key_file()).expanduser()
        if not path.exists():
            raise IdentityError(f"no agent key at {path}: create it with "
                                "netops-concordium key init")
        if os.name == "posix" and path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise IdentityError(f"{path} is readable by other users: chmod 600 {path}")
        try:
            return cls(bytes.fromhex(path.read_text().strip()))
        except ValueError as exc:
            raise IdentityError(f"{path} is not a hex private key") from exc

    @property
    def address(self) -> str:
        return self._account.address

    @property
    def public_key_hex(self) -> str:
        """Uncompressed SEC1 form (04 || x || y), as CIS-8 expects it, without 0x."""
        return "04" + self._public.to_bytes().hex()

    @property
    def compressed_public_key_hex(self) -> str:
        """Compressed SEC1 form (02/03 || x): how CIS-8 stores the key once it is bound."""
        return self._public.to_compressed_bytes().hex()

    def external_key(self) -> dict:
        return {"namespace": NAMESPACE, "key_type": KEY_TYPE,
                "public_key_hex": self.public_key_hex}

    def personal_sign(self, data: bytes) -> str:
        """EIP-191 personal_sign: r || s || v (65 bytes), hex without 0x."""
        _, encode_defunct, _ = _eth()
        signed = self._account.sign_message(encode_defunct(primitive=data))
        return signed.signature.hex().removeprefix("0x")

    def sign_challenge(self, nonce: str) -> str:
        return self.personal_sign(challenge_bytes(nonce))


def challenge_bytes(nonce: str) -> bytes:
    """What the agent signs to answer a client's challenge: prefixed, so a challenge signature
    can never be replayed as a CIS-8 proof or another message."""
    if not nonce or len(nonce) > 256:
        raise IdentityError("the challenge must be 1 to 256 characters")
    return (CHALLENGE_PREFIX + nonce).encode()


def recover_public_key(data: bytes, signature_hex: str) -> str:
    """The uncompressed public key (04...) that made this personal_sign signature over data."""
    _, _, keys = _eth()
    from eth_utils import keccak
    try:
        sig = bytes.fromhex(signature_hex.removeprefix("0x"))
        if len(sig) != 65:
            raise ValueError("a signature is 65 bytes")
        v = sig[64] - 27 if sig[64] >= 27 else sig[64]
        digest = keccak(b"\x19Ethereum Signed Message:\n" + str(len(data)).encode() + data)
        public = keys.Signature(sig[:64] + bytes([v])).recover_public_key_from_msg_hash(digest)
    except Exception as exc:  # any malformed signature is the same refusal
        raise IdentityError(f"invalid signature: {exc}") from exc
    return "04" + public.to_bytes().hex()


def verify_challenge(nonce: str, signature_hex: str, public_key_hex: str) -> bool:
    try:
        return recover_public_key(challenge_bytes(nonce), signature_hex) == public_key_hex.lower()
    except IdentityError:
        return False


def compress(public_key_hex: str) -> str:
    """The compressed form of a secp256k1 public key given compressed or uncompressed.

    CIS-8 accepts the uncompressed key but stores and returns the compressed one, so keys are
    compared in this form."""
    raw = public_key_hex.lower().removeprefix("0x")
    if len(raw) == 66 and raw[:2] in ("02", "03"):
        return raw
    if len(raw) != 130 or not raw.startswith("04"):
        raise IdentityError("not a secp256k1 public key (expected 02/03 + 32 bytes or 04 + 64 bytes)")
    x, y = raw[2:66], int(raw[66:], 16)
    return ("02" if y % 2 == 0 else "03") + x


def describe(key: AgentKey) -> str:
    return json.dumps({"address": key.address, **key.external_key()}, indent=2)
