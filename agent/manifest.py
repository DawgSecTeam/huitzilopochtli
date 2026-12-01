"""On-box manifest loading and signature verification (stdlib-only)."""
import base64
import json
import sys

from common.canon import canonicalize
from common.crypto import signing
from common.schema import Manifest, validate_manifest


def load_manifest(
    manifest_path: str,
    authoring_public_key_path: str | None,
    allow_unsigned: bool = False,
) -> Manifest:
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest_dict = json.load(f)

    # §16/§7: the manifest is signed by the authoring key.
    if "_signature" not in manifest_dict:
        raise ValueError(
            f"manifest at {manifest_path} is missing a '_signature' field; "
            "refusing to run on an unsigned manifest"
        )

    sig_b64 = manifest_dict["_signature"]
    unsigned_dict = {k: v for k, v in manifest_dict.items() if k != "_signature"}

    if authoring_public_key_path is None:
        # §6.7/§16: fail closed on unverifiable input.
        if not allow_unsigned:
            raise ValueError(
                "no authoring_public_key_path configured; refusing to run with "
                "an UNVERIFIED manifest. Set authoring_public_key_path in "
                "agent_config.json, or set \"allow_unsigned_manifest\": true "
                "to accept this risk (development only)."
            )
        print(
            "WARNING: no authoring_public_key_path configured and "
            "allow_unsigned_manifest is set; manifest signature verification "
            "SKIPPED. Do not use in production.",
            file=sys.stderr,
        )
    else:
        with open(authoring_public_key_path, "r", encoding="utf-8") as f:
            public_key = base64.b64decode(f.read().strip(), validate=True)
        canonical_bytes = canonicalize(unsigned_dict)
        sig = base64.b64decode(sig_b64, validate=True)
        if not signing.verify(public_key, canonical_bytes, sig):
            raise ValueError(
                f"manifest at {manifest_path} FAILED signature verification "
                f"against {authoring_public_key_path}; refusing to run"
            )

    schema_errors = validate_manifest(unsigned_dict)
    if schema_errors:
        raise ValueError(
            f"manifest at {manifest_path} failed validation:\n  "
            + "\n  ".join(schema_errors)
        )

    return Manifest.from_dict(unsigned_dict)
