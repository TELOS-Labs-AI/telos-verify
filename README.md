# telos-verify

Verify supported TELOS receipt signatures offline using an independently trusted key.

A receipt is a small JSON file that records an action by an AI agent. telos-verify shows whether the payload, the part that says what was done, still matches the fingerprint stored in the file and, for a signed receipt, whether a key you trust signed it. It makes no network calls.

## Try it

You need Git and Python 3.9 or later.

```bash
git clone https://github.com/TELOS-Labs-AI/telos-verify.git
cd telos-verify
python3 telos_verify.py vectors/sample-receipt.json --quiet
```

The result starts with:

```
VERIFIED (UNSIGNED INTEGRITY ONLY — CONTENT NOT VALIDATED): ...
```

The payload matches the fingerprint. This sample has no signature, so no signature was checked.

Now open `vectors/sample-receipt.json`, change `0.92` to `0.99`, save it, and run the last command again without `--quiet`:

```
FAIL [TV-HASH-004] sample-receipt.json: payload does not match recorded hash
```

Undo your change with `git checkout vectors/sample-receipt.json`.

## Signed receipts

Checking a signature needs one package:

```bash
python3 -m pip install cryptography
```

The signing commands below are for macOS and Linux. Make a practice key, sign the sample with it, and check the result:

```bash
python3 telos_sign.py keygen --out-dir ../telos-try
python3 telos_sign.py sign vectors/sample-receipt.json --key ../telos-try/telos-signing-key.pem --out ../telos-try/signed
python3 telos_verify.py ../telos-try/signed/sample-receipt.json --key ../telos-try/telos-public-key.pem
```

```
ok    sample-receipt.json  SIGNATURE CHECKED: Ed25519 signature verifies under caller-supplied key sha256:...
```

Check it with a different key and it fails. Check it with no key and it is `INCOMPLETE`. Then change `0.92` to `0.99` in the signed file, and it fails with the right key too.

A signed receipt may also show the key that signed it. Do not trust that copy: anyone can make a key and put it there. Get the key from a source you trust and pass it with `--key`.

[More about signed receipts](docs/REFERENCE.md#signed-receipts)

## What the result means

| Exit code | Result | Meaning |
|---|---|---|
| 0 | `VERIFIED` | Every check that applied passed. The words after it say which kind: signed, unsigned integrity only, a mix of the two, or a test bundle under its own key. |
| 1 | `FAILED` | At least one check failed. |
| 2 | `INCOMPLETE` | A check could not be completed, for example because a key is missing. |

A pass does not show that the action happened or that it was right. The agent's name, the kind of receipt, the engine and the time of issue (`agent_id`, `kind`, `engine`, `issued_at`) are outside the fingerprint and the signature, so a pass does not show that they are unchanged. It does not show that a folder is complete: with the newest receipts removed, the rest still passes unless you give `--expected-head` or `--expected-head-file`. Anyone can make an unsigned receipt that passes. To accept only signed receipts, add `--require-signature` and a key with `--key`: an unsigned receipt then gives `INCOMPLETE`.

## Commands

| To check | Run |
|---|---|
| One receipt, or a folder of them | `python3 telos_verify.py PATH` |
| Signed receipts | `python3 telos_verify.py PATH --require-signature --key trusted.pub` |
| A proof bundle | `python3 telos_verify.py --bundle FILE --key trusted.pub` |
| That a chain ends where you expect | `python3 telos_verify.py FOLDER --expected-head sha256:...` |
| For use in a program | add `--json` |

`python3 telos_verify.py --help` lists every option. To check a record you downloaded from TES, follow [these steps](https://telos-labs.ai/TES/verify-steps).

### Structure and field checks

Each check has an id, such as `TV-HASH-004`. `python3 telos_verify.py --list-checks` prints them all. [What each one checks](docs/REFERENCE.md#structure-and-field-checks)

### Anchored mode

Checks a signing key against a root key you already trust. [How it works](docs/REFERENCE.md#anchored-mode)

## Install

### From a repository checkout

The clone above is the install. There is no package on PyPI yet. [Setup details](docs/REFERENCE.md#from-a-repository-checkout)

## Where it fits

- [telos-receipt](https://github.com/TELOS-Labs-AI/telos-receipt) writes receipts.
- **telos-verify** checks them.
- [telos-mcp](https://github.com/TELOS-Labs-AI/telos-mcp) lets any MCP client try the TELOS tools with sample scores.
- [record-of-trust](https://github.com/TELOS-Labs-AI/record-of-trust) publishes the TELOS root key.

## Links

[Full reference](docs/REFERENCE.md) · [Changes](CHANGELOG.md) · [Report a security problem](SECURITY.md) · [telos-labs.ai](https://telos-labs.ai)

Apache License 2.0. See [LICENSE](LICENSE).
