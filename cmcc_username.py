#!/usr/bin/env python3
"""China Mobile v1.4 MakeEncodeUserName equivalent. No credentials stored."""
import argparse
import getpass
import re
import sys
import uuid


def encode_username(username, nonce=None):
    if not username or not username.isascii():
        raise ValueError('Account must be nonempty ASCII; non-ASCII codepage is not verified')
    nonce = uuid.uuid4().hex if nonce is None else nonce
    if not re.fullmatch(r'[0-9a-f]{32}', nonce):
        raise ValueError('Nonce must be 32 lowercase hexadecimal characters')
    # Original .NET Encoding.Default.GetBytes: ASCII accounts are codepage-independent.
    seed = nonce[:3] + username[:3] if len(username) >= 3 else nonce[:6]
    check = (177 * sum(seed.encode('ascii')) + 5166) % 10000
    return nonce + f'{check:04d}' + '01' + username


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--nonce', help='Fixed nonce for reproducible offline verification')
    args = parser.parse_args()
    account = getpass.getpass('Broadband account (hidden): ')
    try:
        print(encode_username(account, args.nonce))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
