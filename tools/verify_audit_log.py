#!/usr/bin/env python3
"""
Check a downloaded audit log against signed checkpoints, away from the server.

    python3 verify_audit_log.py audit-log.jsonl audit-checkpoints.jsonl --public-key KEY

- audit-log.jsonl          Audit Logs > Download log
- audit-checkpoints.jsonl  your own earlier copy, not one from the server you check
- KEY                      "public_key" from /api/v1/audit/verify, noted when you
                           installed the server. Repeat the option after a key change.

Needs Python 3.9+ and the "cryptography" package. No secret and no network.
Exit code: 0 if everything fits, 1 if not.
"""

import argparse
import base64
import hashlib
import json
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def read_checkpoint(line, trusted_keys):
    data = json.loads(line)
    signature = base64.b64decode(data.pop("signature"))
    if data["key"] not in trusted_keys:
        raise ValueError(f"signed with a key you didn't give: {data['key']}")
    content = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(data["key"])).verify(
            signature, content
        )
    except InvalidSignature:
        raise ValueError("the signature is wrong") from None
    return data


def check(log_lines, checkpoint_lines, trusted_keys):
    """Yields one text per problem. Returns (entries, newest checkpoint)."""
    checkpoints = {}
    for i, line in enumerate(checkpoint_lines, 1):
        try:
            checkpoint = read_checkpoint(line, trusted_keys)
            checkpoints.setdefault(checkpoint["size"], []).append(checkpoint)
        except (ValueError, KeyError) as e:
            yield f"checkpoint line {i}: {e}"
    if not checkpoints:
        yield "there is no usable checkpoint, so nothing was compared"

    digest, size, last = hashlib.sha256(), 0, 0
    for line in log_lines:
        digest.update(line)
        size += 1
        number = json.loads(line)["seq"]
        if number != last + 1:
            yield f"entry {number}: entries are missing before it"
        last = number
        for checkpoint in checkpoints.get(size, []):
            if checkpoint["sha256"] != digest.hexdigest():
                yield (
                    f"entries 1 to {number} are not what they were on "
                    f"{checkpoint['time']}"
                )
                checkpoints = {}  # all later ones would differ too
                break
    newest = max(checkpoints, default=0)
    if newest > size:
        yield (
            f"the newest entries are gone: {newest} on "
            f"{checkpoints[newest][-1]['time']}, only {size} now"
        )
    return size, checkpoints.get(newest, [None])[-1]


def main():
    parser = argparse.ArgumentParser(
        description="Check an audit log against signed checkpoints."
    )
    parser.add_argument("log")
    parser.add_argument("checkpoints")
    parser.add_argument("--public-key", action="append", required=True)
    args = parser.parse_args()

    problems = 0
    with open(args.log, "rb") as log, open(args.checkpoints, "rb") as checkpoints:
        result = check(log, checkpoints, args.public_key)
        while True:
            try:
                print(f"PROBLEM: {next(result)}")
                problems += 1
            except StopIteration as end:
                size, newest = end.value
                break
    if problems:
        return 1
    print(f"OK: {size} entries fit the checkpoint of {newest['time']}.")
    if size > newest["size"]:
        print(f"The newest {size - newest['size']} are not covered by it yet.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
