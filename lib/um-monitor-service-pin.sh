# The pinned identity of the PUBLISHED um-monitor-service component release.
#
# Same trust model as lib/um-config-txn-pin.sh: the expected digest lives in this
# reviewed file, not in the download. A SHA256SUMS fetched from the same place as the
# binary proves only that the two agree with each other; a digest the download cannot
# reach proves what was actually reviewed.
#
# HOW IT IS MAINTAINED. This file changes only when a NEW component candidate is
# published by .github/workflows/um-monitor-service-release.yml. A component version is
# immutable: if the code needs a fix, that is a new version and a new tag, and this file
# is updated to the new digests in the follow-up Integration Commit. Editing these
# values to match a download you are trying to install is the exact failure this file
# exists to prevent.
#
# Manifest schema: um-monitor-service-artifact/1
#
# Keep this file data-only. Nothing here may compute, download or guess: the installer
# reads these values and compares them, and a value it cannot read is a refusal.
#
# PUBLICATION STATE.
#
# "unpublished" means no um-monitor-service component candidate has been published yet.
# The installer refuses outright on this value rather than comparing a real download
# against a stand-in. As of 2026-12-18 no `um-monitor-service-v*` tag has been pushed
# and no release exists; the workflow and the build-identity code are in place, but a
# release candidate may only be cut after the release gates pass (final exact-HEAD CI
# green, independent review, then the tag-run itself). This file must stay "unpublished"
# until the workflow's own Step Summary prints real digests for an Integration Commit.
SBXCM_UM_MONITOR_SERVICE_PIN_STATE="unpublished"

# The component version the installer expects. Empty until publication.
SBXCM_UM_MONITOR_SERVICE_PIN_VERSION=""

# The reviewed source binding: the commit whose tree and artifact were built and the tree
# itself. The digest alone says WHICH BYTES; these make the installer check the binary's
# own `--version` source_commit/source_tree against reviewed source rather than trusting
# the binary's self-report. Required for a published pin (40 lowercase hex each); the
# release workflow prints all four values in its summary.
SBXCM_UM_MONITOR_SERVICE_PIN_COMMIT=""
SBXCM_UM_MONITOR_SERVICE_PIN_TREE=""

# Where the artifact for each host architecture is downloaded from. A location, not
# evidence: nothing in it is trusted until the digest below matches.
SBXCM_UM_MONITOR_SERVICE_PIN_BASE_URL=""

# Trusted digests, per architecture, of the artifacts published for PIN_VERSION. Empty
# until publication: the installer checks the shape (64 lowercase hex) before it
# compares, so a placeholder can never be mistaken for a corrupt download.
SBXCM_UM_MONITOR_SERVICE_PIN_SHA256_AMD64=""
SBXCM_UM_MONITOR_SERVICE_PIN_SHA256_ARM64=""