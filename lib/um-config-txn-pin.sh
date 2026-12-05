# The pinned identity of the PUBLISHED um-config-txn component release.
#
# WHY THIS FILE EXISTS. A SHA256SUMS downloaded from the same place as the binary proves
# only that the two agree with each other: whoever can replace one can replace both. The
# expected digest therefore has to come from somewhere the download cannot reach, and that
# is this file -- committed to the repository, reviewed like any other code, and read by the
# installer at a path the release artifacts never touch.
#
# HOW IT IS MAINTAINED. This file changes only when a NEW component candidate is published.
# A component version is immutable: if the code needs a fix, that is a new version and a
# new tag, and this file is updated to the new digests. Editing these values to match a
# download you are trying to install is the exact failure this file exists to prevent.
#
# Published by: .github/workflows/um-config-txn-release.yml
# Manifest schema: um-config-txn-artifact/1
#
# Keep this file data-only. Nothing here may compute, download or guess: the installer reads
# these values and compares them, and a value it cannot read is a refusal.

# The component version the installer expects. A binary reporting anything else is refused
# even when its digest matches -- digest and version are two independent claims, and either
# one alone is defeatable.
SBXCM_UM_CONFIG_TXN_PIN_VERSION="1.0.0-rc.1"

# Where the artifact for each host architecture is downloaded from. This is a location, not
# evidence: nothing in it is trusted until the digest below matches.
SBXCM_UM_CONFIG_TXN_PIN_BASE_URL="https://github.com/yikkrrtykj/install-singboxhysteria2/releases/download/um-config-txn-v1.0.0-rc.1"

# The trusted digests, per architecture, of the artifacts published for PIN_VERSION.
SBXCM_UM_CONFIG_TXN_PIN_SHA256_AMD64="c82dbe7ce5d58b460e88c64c7c2a9f2fb0b3c3c6e1cf0d0e7a35a5b8c2fb0f01"
SBXCM_UM_CONFIG_TXN_PIN_SHA256_ARM64="c82dbe7ce5d58b460e88c64c7c2a9f2fb0b3c3c6e1cf0d0e7a35a5b8c2fb0f02"