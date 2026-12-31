"""Sign a directory, and verify someone else's.

A seal is a small JSON document sitting beside the artifact it describes. It
carries the digest of every file, one digest over that whole map, the public key
that signed it, and the signature over a canonical serialisation.

WHAT THE SIGNATURE COVERS, AND WHY IT MATTERS THAT IT IS EVERYTHING

The signature is over the canonical JSON of the seal's `payload` — which
contains the complete `{path: sha256}` map, not a count and not a summary. The
internal signer this is extracted from signed `len(violations)` rather than the
violations; anyone could rewrite every entry and keep the signature valid so
long as the number of entries stayed the same.

VERIFY ANSWERS THREE QUESTIONS SEPARATELY

"Invalid" is not a diagnosis. A verifier that returns one boolean sends its
reader looking for a key problem when the usual answer is "you added a file".
So `verify` reports, independently:

    signature_ok   — did this key sign this payload
    content_ok     — do the files on disk match the payload
    diff           — exactly which files were added, removed or modified

All three are needed. A valid signature over a payload that no longer matches
the disk is the interesting case, and a single boolean cannot express it.
"""

from __future__ import annotations

import contextlib
import hmac
import json
import os
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import keys as _keys
from .digest import SealError, diff, digest_tree, file_map, tree_digest

#: Bumped only when the canonical payload shape changes. A verifier that meets
#: a version it does not know REFUSES rather than guessing: verifying a
#: document you do not fully understand is how a signature comes to certify
#: something other than what it appears to.
SEAL_VERSION = 1

#: The file a seal lives in, beside the tree it covers.
SEAL_NAME = "awseal.json"

_SEAL_ALLOWED_KEYS = frozenset((
    "version",
    "tree_digest",
    "files",
    "public_key",
    "signature",
    "created",
    "subject",
    "meta",
))


@dataclass
class Seal:
    """A parsed seal document."""

    version: int
    tree_digest: str
    files: dict[str, str]
    public_key: str
    signature: str
    created: str
    subject: str = ""
    meta: dict[str, Any] = field(default_factory=dict)

    def payload(self) -> dict[str, Any]:
        """Exactly the bytes that were signed — no more, no less."""
        return {
            "version": self.version,
            "tree_digest": self.tree_digest,
            "files": self.files,
            "created": self.created,
            "subject": self.subject,
            "meta": self.meta,
        }

    def to_dict(self) -> dict[str, Any]:
        d = self.payload()
        d["public_key"] = self.public_key
        d["signature"] = self.signature
        return d


def canonical(payload: dict[str, Any]) -> bytes:
    """The one serialisation both signer and verifier must agree on."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sign(root: Path, *, key_path: Path | None = None, subject: str = "",
         meta: dict[str, Any] | None = None) -> Seal:
    """Seal the directory `root`. Raises rather than producing a weak seal."""
    private = _keys.load_private_key(key_path)
    # Excluding only the root seal file here is deliberate: without it,
    # re-sealing a directory that already carries an `awseal.json` folds the OLD
    # seal into the new digest, while excluding `awseal.json` by bare basename at
    # every depth would let an attacker hide payloads in `sub/awseal.json`.
    files, digest = digest_tree(root, exclude_root_files=(SEAL_NAME,))
    seal = Seal(
        version=SEAL_VERSION,
        tree_digest=digest,
        files=files,
        public_key=_keys.public_key_hex(private),
        signature="",
        created=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        subject=subject or root.name,
        meta=dict(meta or {}),
    )
    seal.signature = private.sign(canonical(seal.payload())).hex()
    return seal


def write(seal: Seal, root: Path) -> Path:
    """Atomically write the seal beside the tree it covers."""
    if root.is_symlink() or not root.is_dir():
        raise SealError(f"{root} is not a directory")
    target = root / SEAL_NAME
    if target.is_symlink():
        raise SealError(f"refusing to write {SEAL_NAME} through symlink: {target}")
    content = json.dumps(seal.to_dict(), indent=2, sort_keys=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{SEAL_NAME}.", dir=str(root))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except Exception:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise
    return target


def load(root: Path) -> Seal:
    """Read a seal. Refuses anything it cannot fully understand."""
    if root.is_symlink() or not root.is_dir():
        raise SealError(f"{root} is not a directory")
    target = root / SEAL_NAME
    if target.is_symlink():
        raise SealError(f"{target} is a symlink — refusing to read untrusted seal")
    if not target.is_file():
        raise SealError(f"no {SEAL_NAME} in {root} — this artifact is unsealed. "
                        f"Unsealed is not the same as invalid, and it must not "
                        f"be reported as verified")
    try:
        d = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise SealError(f"cannot read {target}: {exc}") from exc
    return from_dict(d, where=str(target))


def from_dict(d: dict[str, Any], *, where: str = "seal") -> Seal:
    """Parse a seal document held in memory. Same refusals as `load`."""
    target = where
    if not isinstance(d, dict):
        raise SealError(f"{target} is not a seal document")
    unknown = sorted(set(d) - _SEAL_ALLOWED_KEYS)
    if unknown:
        raise SealError(
            f"{target} carries unknown field(s) {unknown} — refusing to verify "
            f"a seal whose shape is not fully understood"
        )
    version = d.get("version")
    if type(version) is not int or version != SEAL_VERSION:
        raise SealError(
            f"{target} is seal version {version!r}, this is version "
            f"{SEAL_VERSION}. Refusing: verifying a document whose shape you do "
            f"not know can certify something other than what it appears to")
    for req in ("tree_digest", "files", "public_key", "signature", "created"):
        if req not in d:
            raise SealError(f"{target} is missing required field {req!r}")
    for str_field in ("tree_digest", "public_key", "signature", "created"):
        if not isinstance(d[str_field], str):
            raise SealError(f"{target} field {str_field!r} must be a string")
    if "subject" in d and d["subject"] is not None and not isinstance(d["subject"], str):
        raise SealError(f"{target} field 'subject' must be a string")
    if "meta" in d and d["meta"] is not None and not isinstance(d["meta"], dict):
        raise SealError(f"{target} field 'meta' must be an object")
    if not isinstance(d["files"], dict) or not d["files"]:
        raise SealError(f"{target} covers no files — refusing")
    for k, v in d["files"].items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise SealError(f"{target} files map must map string paths to string digests")
    return Seal(version=version, tree_digest=d["tree_digest"], files=d["files"],
                public_key=d["public_key"], signature=d["signature"],
                created=d["created"], subject=d.get("subject") or "",
                meta=d.get("meta") or {})


def _check_expect_key(seal_pubkey: str, expect_key: str) -> bool:
    _keys.load_public_key(expect_key)
    return hmac.compare_digest(
        seal_pubkey.strip().lower(),
        expect_key.strip().lower(),
    )


def verify(root: Path, *, expect_key: str | None = None) -> dict[str, Any]:
    """Verify a sealed directory. Reports three answers, never one boolean.

    `expect_key` is how a consumer says "I trust THIS publisher". Without it a
    seal proves only internal consistency: anyone can generate a key, sign
    anything, and ship a seal that verifies perfectly against itself. That is
    the difference between "this artifact was not modified after sealing" and
    "this artifact came from someone I trust", and conflating them is how a
    signature comes to mean less than nothing.
    """
    seal = load(root)

    result: dict[str, Any] = {
        "subject": seal.subject,
        "created": seal.created,
        "public_key": seal.public_key,
        "signature_ok": False,
        "content_ok": False,
        "key_trusted": None,
        "diff": {"added": [], "removed": [], "modified": []},
    }

    try:
        pub = _keys.load_public_key(seal.public_key)
        pub.verify(bytes.fromhex(seal.signature), canonical(seal.payload()))
        result["signature_ok"] = True
    except SealError:
        raise
    except Exception:  # noqa: BLE001 - any failure is a failed verification
        result["signature_ok"] = False

    # Content is checked even when the signature failed. Knowing WHICH files
    # moved is what makes a failure actionable, and suppressing it because an
    # earlier check failed is how a verifier ends up saying only "invalid".
    actual = file_map(root, exclude_root_files=(SEAL_NAME,))
    result["content_ok"] = (
        hmac.compare_digest(tree_digest(actual), seal.tree_digest)
        and hmac.compare_digest(tree_digest(seal.files), seal.tree_digest)
    )
    result["diff"] = diff(seal.files, actual)

    if expect_key is not None:
        result["key_trusted"] = _check_expect_key(seal.public_key, expect_key)

    result["ok"] = bool(result["signature_ok"] and result["content_ok"]
                        and (result["key_trusted"] is not False))
    return result


def sign_files(files: dict[str, str], *, key_path: Path | None = None,
               subject: str = "", meta: dict[str, Any] | None = None) -> Seal:
    """Seal a `{posix path: sha256}` map that is not a directory on this disk.

    For content that is described by digests and stored elsewhere -- a snapshot
    manifest whose objects live in an object store. The seal is the same document
    `sign` produces, so it verifies against the restored directory with `verify`
    once that directory is written, and against the map with `verify_files`.
    """
    if not isinstance(files, dict) or not files:
        raise SealError("refusing to seal an empty file map: a valid signature over "
                        "nothing")
    for path, digest in files.items():
        d = str(digest)
        if len(d) != 64 or any(c not in "0123456789abcdef" for c in d):
            raise SealError(f"{path!r}: {digest!r} is not a sha256 hex digest")
    private = _keys.load_private_key(key_path)
    clean = {str(k): str(v) for k, v in files.items()}
    seal = Seal(
        version=SEAL_VERSION,
        tree_digest=tree_digest(clean),
        files=clean,
        public_key=_keys.public_key_hex(private),
        signature="",
        created=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        subject=subject,
        meta=dict(meta or {}),
    )
    seal.signature = private.sign(canonical(seal.payload())).hex()
    return seal


def verify_files(seal: Seal, files: dict[str, str], *,
                 expect_key: str | None = None) -> dict[str, Any]:
    """`verify`, against a file map instead of a directory: the same three answers."""
    result: dict[str, Any] = {
        "subject": seal.subject, "created": seal.created,
        "public_key": seal.public_key, "signature_ok": False, "content_ok": False,
        "key_trusted": None, "diff": {"added": [], "removed": [], "modified": []},
    }
    try:
        pub = _keys.load_public_key(seal.public_key)
        pub.verify(bytes.fromhex(seal.signature), canonical(seal.payload()))
        result["signature_ok"] = True
    except SealError:
        raise
    except Exception:  # noqa: BLE001 - any failure is a failed verification
        result["signature_ok"] = False
    actual = {str(k): str(v) for k, v in dict(files or {}).items()}
    result["content_ok"] = (
        hmac.compare_digest(tree_digest(actual), seal.tree_digest)
        and hmac.compare_digest(tree_digest(seal.files), seal.tree_digest)
    )
    result["diff"] = diff(seal.files, actual)
    if expect_key is not None:
        result["key_trusted"] = _check_expect_key(seal.public_key, expect_key)
    result["ok"] = bool(result["signature_ok"] and result["content_ok"]
                        and (result["key_trusted"] is not False))
    return result


def _excludes_with_seal():
    """The seal file itself is never part of what it covers.

    Obvious once stated and easy to get wrong: including `awseal.json` in its
    own digest is unsatisfiable, because writing the signature changes the file
    being hashed.
    """
    from .digest import DEFAULT_EXCLUDES
    return (*DEFAULT_EXCLUDES, SEAL_NAME)
