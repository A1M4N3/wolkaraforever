#!/bin/bash
# ContainerBuilder.c against platform/tools/build_signed_container.py --sign none: byte-identical
# containers for every accepted fixture, the same message for every rejected one. Host-only (cc,
# python3, no Xcode), so it runs from the repository rather than the prepared tree. Set
# WF_CONTAINER_GOLDEN to a local directory with a real executable, its capture and the Python
# tool's final.unsigned.dylib to add that pair; those files are never committed.
set -euo pipefail
cd "$(dirname "$0")/../.."
PYTHONDONTWRITEBYTECODE=1 exec python3 wolkaraforever/LocalSigning/tests/test_container_builder.py "$@" </dev/null
