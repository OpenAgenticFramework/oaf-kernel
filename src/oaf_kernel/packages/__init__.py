# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Extension packages (ADR 0002) and the one verifier (ADR 0018), for M5 install and box start.

- ``identity``: the identity digest of a package tree, refusing every entry rule 1 refuses.
- ``manifest``: ``oaf-extension.json``, schema version 1, closed.
- ``extract``: ``safe_extract`` of a ``.oafx`` archive into a fresh directory.
- ``verify``: ``verify_package``, the one verifier (DSSE, chain to a pinned root, revocation,
  approved publishers), and the envelope format its signers write.
"""

from oaf_kernel.packages.extract import safe_extract
from oaf_kernel.packages.identity import identity_digest
from oaf_kernel.packages.manifest import ExtensionManifest, load_manifest, parse_manifest
from oaf_kernel.packages.verify import (
    BUNDLE_PAYLOAD_TYPE,
    PACKAGE_PAYLOAD_TYPE,
    VerifiedPackage,
    verify_package,
)

__all__ = [
    "BUNDLE_PAYLOAD_TYPE",
    "PACKAGE_PAYLOAD_TYPE",
    "ExtensionManifest",
    "VerifiedPackage",
    "identity_digest",
    "load_manifest",
    "parse_manifest",
    "safe_extract",
    "verify_package",
]
