"""`qguard keygen / seal / open / sign / verify`: the wrappers from the command line."""

from __future__ import annotations

import argparse
import os
import sys

DEFAULT_ALG = {"kem": "X-Wing", "sig": "Ed25519+ML-DSA-65"}
EXIT_OK, EXIT_FAIL, EXIT_USAGE = 0, 1, 2


def add_parsers(sub) -> None:
    p = sub.add_parser("keygen", help="generate a post-quantum key pair")
    p.add_argument("-t", "--type", choices=["kem", "sig"], default="kem",
                   help="kem = encryption keys (default, X-Wing); sig = signing keys "
                        "(Ed25519+ML-DSA-65)")
    p.add_argument("--alg", help="algorithm, e.g. X-Wing, ML-KEM-1024, ML-DSA-87, Falcon-512")
    p.add_argument("--backend", choices=["auto", "pyca", "oqs"], default="auto")
    p.add_argument("-o", "--output", required=True, metavar="PREFIX",
                   help="writes PREFIX.key (private, mode 0600) and PREFIX.pub")
    p.add_argument("--format", choices=["pem", "jwk"], default="pem")
    p.add_argument("--force", action="store_true", help="overwrite existing key files")

    p = sub.add_parser("seal", help="encrypt a file to a public key (X25519 + ML-KEM-768)")
    p.add_argument("-k", "--key", required=True, help="recipient's public key file")
    p.add_argument("input")
    p.add_argument("-o", "--output", required=True)
    p.add_argument("--force", action="store_true", help="overwrite the output file")

    p = sub.add_parser("open", help="decrypt a file made by `qguard seal`")
    p.add_argument("-k", "--key", required=True, help="your private key file")
    p.add_argument("input")
    p.add_argument("-o", "--output", required=True)
    p.add_argument("--force", action="store_true", help="overwrite the output file")

    p = sub.add_parser("sign", help="sign a file (detached signature)")
    p.add_argument("-k", "--key", required=True, help="your private signing key file")
    p.add_argument("file")
    p.add_argument("-o", "--output", help="signature file (default: FILE.qsig)")
    p.add_argument("--force", action="store_true", help="overwrite the signature file")

    p = sub.add_parser("verify", help="verify a file against a detached signature")
    p.add_argument("-k", "--key", required=True, help="signer's public key file")
    p.add_argument("file")
    p.add_argument("signature", nargs="?", help="signature file (default: FILE.qsig)")


COMMANDS = ("keygen", "seal", "open", "sign", "verify")


def _refuse_overwrite(path: str, force: bool) -> None:
    if os.path.exists(path) and not force:
        raise FileExistsError(f"{path} already exists (use --force to overwrite)")


def run(args: argparse.Namespace) -> int:
    """Run a crypto command. Expected problems become a one-line error and exit code 2."""
    from .wrap import BackendUnavailable, DecryptionError
    from .wrap.keys import KeyFormatError

    try:
        return _HANDLERS[args.command](args)
    except DecryptionError as exc:
        print(f"qguard: {exc}", file=sys.stderr)
        return EXIT_FAIL
    except (KeyFormatError, BackendUnavailable, FileExistsError, FileNotFoundError,
            IsADirectoryError, PermissionError, ValueError) as exc:
        print(f"qguard: {exc}", file=sys.stderr)
        return EXIT_USAGE


def _keygen(args) -> int:
    from .wrap import scheme_for
    from .wrap.keys import from_keypair, save_key

    algorithm = args.alg or DEFAULT_ALG[args.type]
    private_path, public_path = args.output + ".key", args.output + ".pub"
    for path in (private_path, public_path):
        _refuse_overwrite(path, args.force)
    private, public = from_keypair(scheme_for(algorithm, args.backend).keygen())
    save_key(private, private_path, args.format, overwrite=args.force)
    save_key(public, public_path, args.format, overwrite=args.force)
    print(f"{algorithm} key pair written:\n  private: {private_path}  (keep secret)\n"
          f"  public:  {public_path}")
    return EXIT_OK


def _seal(args) -> int:
    from .wrap.keys import load_key
    from .wrap.stream import seal_file

    key = load_key(args.key).public_key()
    if key.algorithm != "X-Wing":
        raise ValueError(f"`seal` needs an X-Wing key (qguard keygen -t kem); got {key.algorithm}")
    _refuse_overwrite(args.output, args.force)
    size = seal_file(key.data, args.input, args.output)
    print(f"Encrypted {args.input} -> {args.output} ({size} bytes)")
    return EXIT_OK


def _open(args) -> int:
    from .wrap.keys import PRIVATE, load_key
    from .wrap.stream import open_file

    key = load_key(args.key)
    if key.kind != PRIVATE:
        raise ValueError("`open` needs the private key file (PREFIX.key), not the public one")
    if key.algorithm != "X-Wing":
        raise ValueError(f"`open` needs an X-Wing key; got {key.algorithm}")
    _refuse_overwrite(args.output, args.force)
    size = open_file(key.data, args.input, args.output, backend=key.backend or "auto")
    print(f"Decrypted {args.input} -> {args.output} ({size} bytes)")
    return EXIT_OK


def _sign(args) -> int:
    from .wrap.filesig import sign_file
    from .wrap.keys import load_key

    out = args.output or args.file + ".qsig"
    _refuse_overwrite(out, args.force)
    text = sign_file(load_key(args.key), args.file)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(f"Signed {args.file} -> {out}")
    return EXIT_OK


def _verify(args) -> int:
    from .wrap.filesig import verify_file
    from .wrap.keys import load_key

    sig_path = args.signature or args.file + ".qsig"
    with open(sig_path, encoding="utf-8", errors="replace") as fh:
        text = fh.read(1_000_000)
    key = load_key(args.key)
    if verify_file(key, args.file, text):
        print(f"OK: {args.file} matches the signature ({key.algorithm})")
        return EXIT_OK
    print(f"FAILED: {args.file} does not match the signature", file=sys.stderr)
    return EXIT_FAIL


_HANDLERS = {"keygen": _keygen, "seal": _seal, "open": _open, "sign": _sign, "verify": _verify}
