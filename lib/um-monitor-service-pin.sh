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
# Source S and both Linux digests were checked against release run 51927612109,
# the downloaded release assets and an independent clean rebuild.
# https://github.com/yikkrrtykj/install-singboxhysteria2/actions/runs/51927612109
SBXCM_UM_MONITOR_SERVICE_PIN_STATE="published"
SBXCM_UM_MONITOR_SERVICE_PIN_VERSION="0.10.0-rc.1"
SBXCM_UM_MONITOR_SERVICE_PIN_COMMIT="c0138f758fcb7b45a0df6e9fee10df743bf2c7bc"
SBXCM_UM_MONITOR_SERVICE_PIN_TREE="8d85017cfd23ac28b2b84c622e5d4bddd52830e5"
SBXCM_UM_MONITOR_SERVICE_PIN_BASE_URL="https://github.com/yikkrrtykj/install-singboxhysteria2/releases/download/um-monitor-service-v0.10.0-rc.1"
SBXCM_UM_MONITOR_SERVICE_PIN_SHA256_AMD64="096b86e15db705905c3ab57c3d514036ca93a2b5f002587231067df4287c5bea"
SBXCM_UM_MONITOR_SERVICE_PIN_SHA256_ARM64="e99b7091f412ea8e3cc2491121a93b8ca2fc2e969445d6db54d970da89527105"
