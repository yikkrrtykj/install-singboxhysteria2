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

# PUBLICATION STATE.
#
# "unpublished" means no component candidate has been published yet, and the digests below
# are not real. The installer refuses outright on this value rather than comparing a real
# download against a stand-in: a stand-in would fail as "digest mismatch", which reads as a
# corrupt download when the truth is that there is nothing to download yet, and it would
# invite someone to "fix" it by pasting whatever the download hashed to -- turning this file
# from an independent check into a rubber stamp.
#
# The release workflow stamps this to "published" in the Integration Commit, together with
# the digests it read off the artifacts it built. Nothing else may change it.
SBXCM_UM_CONFIG_TXN_PIN_STATE="published"

# The component version the installer expects. A binary reporting anything else is refused
# even when its digest matches -- digest and version are two independent claims, and either
# one alone is defeatable.
#
# 1.0.0-rc.1 was tagged and never published: its build job died at the arm64 step
# ("qemu-user-static has no installation candidate" on the rolled 26.04 image) before any
# release was created, so no artifact of that version ever existed. 1.0.0-rc.2 fixed that by
# pinning the build image, then died one step later in its own verification, because
# `sha256sum -c` was resolving artifact names from the repo root instead of um/dist.
#
# Both are superseded, not retracted: nothing was ever published under either version, so
# there is nothing to retract and no published bytes were changed. rc.3 is the corrected
# candidate -- same source capability as rc.1, with the arm64 artifact EXECUTED under qemu
# and the published SHA256SUMS verified against the artifacts it names.
SBXCM_UM_CONFIG_TXN_PIN_VERSION="1.0.0-rc.3"

# Where the artifact for each host architecture is downloaded from. This is a location, not
# evidence: nothing in it is trusted until the digest below matches.
SBXCM_UM_CONFIG_TXN_PIN_BASE_URL="https://github.com/yikkrrtykj/install-singboxhysteria2/releases/download/um-config-txn-v1.0.0-rc.3"

# The trusted digests, per architecture, of the artifacts published for PIN_VERSION.
#
# These were read off the PUBLISHED artifacts, after downloading them independently of the
# build that produced them and re-hashing locally; the published SHA256SUMS verified against
# the bytes it names (both `OK`). They are not copied from anything the download asserts
# about itself -- a digest taken from the same place as the bytes proves only that the two
# agree, which is exactly the check an attacker who controls the download can satisfy.
#
# If these stop matching, the artifacts changed under a version that must not change. That is
# a compromised or republished release, not a corrupt download to be re-pinned: investigate
# before touching either value.
SBXCM_UM_CONFIG_TXN_PIN_SHA256_AMD64="46a1740898baa8b44cce1c4f7869512a66df4c79aacc8c47b5e81daebf0b45da"
SBXCM_UM_CONFIG_TXN_PIN_SHA256_ARM64="0b201ff395430c757a27d80985e79e59068163c57cea7c3bbcfa6c7c1309bf1a"