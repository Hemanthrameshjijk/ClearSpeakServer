"""Makes ClearSpeak Cloud's online signing key and its certificate from the root key, so the root key can stay offline.

    python scripts/make_cloud_key.py <root.key> <new cloud.key> <new cloud.chain> [days, default 730]

Asks for the root key's passphrase and a passphrase for the new key (at least 12 characters). Then on the Cloud server:

    LICSRV_SIGNING_KEY_FILE=<cloud.key>   LICSRV_KEY_PASSPHRASE=<its passphrase>   LICSRV_CHAIN_FILE=<cloud.chain>
    LICSRV_EXPECTED_PUBLIC_KEY stays the ROOT public key (the one built into the app).

Only switch the Cloud to this key once every PC runs an app that checks certificate chains (`oc`); older apps refuse
tokens not signed by the root key itself. Keep root.key and its passphrase offline (two copies) after that: it is only
needed again to make the next cloud key, before this certificate ends."""

import getpass
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from licsrv import keys, tokens  # noqa: E402


def main() -> None:
    if len(sys.argv) not in (4, 5):
        print(__doc__)
        sys.exit(2)
    root_path, key_path, chain_path = (Path(a) for a in sys.argv[1:4])
    days = int(sys.argv[4]) if len(sys.argv) == 5 else 730
    if chain_path.exists():
        sys.exit(f"{chain_path} already exists; refusing to overwrite it")
    root = keys.load_encrypted_key(root_path, getpass.getpass("Root key passphrase: "))
    pw = getpass.getpass("Passphrase for the new cloud key (12+ characters): ")
    if pw != getpass.getpass("Again: "):
        sys.exit("The passphrases differ.")
    pub = keys.write_encrypted_key(key_path, pw)
    now = int(time.time())
    cert = tokens.Cert(kind="cloud", key=tokens.b64e(pub), iat=now, exp=now + days * 86400, cid=str(uuid.uuid4()))
    text = tokens.build_cert(cert, root.sign)
    tokens.resolve_chain([text], root.public_key())  # check before writing
    chain_path.write_text(text + "\n", encoding="utf-8")
    print(f"root public key:  {root.public_key().hex()}  (LICSRV_EXPECTED_PUBLIC_KEY, unchanged)")
    print(f"cloud public key: {pub.hex()}")
    print(f"certificate valid {days} days, until {time.strftime('%Y-%m-%d', time.gmtime(cert.exp))}; written to {chain_path}")


if __name__ == "__main__":
    main()
