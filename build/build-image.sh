#!/bin/sh
#
# Full custom OPNsense firmware image via opnsense/tools, with this
# core fork and its dhcp6c upstream (https://github.com/contemno/dhcp6c)
# baked in.
#
# This is the heavyweight path: opnsense/tools checks out the OPNsense
# forks of FreeBSD src, ports, core and plugins (many GB) and builds a
# complete firmware image.  Run it on a real FreeBSD builder (bare
# metal or VM) whose major version matches the target release --
# expect tens of GB of disk and hours of build time.  Not suited to CI
# runners or containers.
#
# After `make update` fetches the source trees, two overrides are
# applied before building:
#
#   - /usr/ports/opnsense/dhcp6c is pointed at the dhcp6c fork
#     (GH_ACCOUNT/GH_TAGNAME) and its distinfo is regenerated
#   - /usr/core is set to this repository's commit
#
# Both overrides are undone and reapplied on every run, so repeated
# builds keep working after `make update` pulls new trees.
#
# usage: build-image.sh [-a gh-account] [-t dhcp6c-ref] [-c core-ref]
#                       <settings> [target]
#
#   settings  release configuration under tools/config, e.g. 26.1
#   target    tools make target, e.g. vga, serial, nano, dvd
#             (see https://github.com/opnsense/tools for the full list
#             and for image output locations)
#   -a  GitHub account owning both forks    (default: contemno)
#   -t  dhcp6c tag or full commit hash      (default: current master
#       head of the -a account's dhcp6c repository)
#   -c  core tag or full commit hash        (default: HEAD of the
#       checkout this script runs from; must be pushed to the fork,
#       as /usr/core fetches it from GitHub)

set -eu

FORK_ACCOUNT=contemno
DHCP6C_REF=
CORE_REF=

while getopts a:c:t:h opt; do
	case $opt in
	a) FORK_ACCOUNT=$OPTARG ;;
	c) CORE_REF=$OPTARG ;;
	t) DHCP6C_REF=$OPTARG ;;
	h|*) sed -n '2,36p' "$0"; exit 1 ;;
	esac
done
shift $((OPTIND - 1))

SETTINGS=${1:?usage: build-image.sh [options] <settings e.g. 26.1> [target e.g. vga]}
TARGET=${2:-vga}

SELF_REPO=$(dirname "$(dirname "$(realpath "$0")")")

if [ -z "$CORE_REF" ]; then
	CORE_REF=$(git -C "$SELF_REPO" rev-parse HEAD 2> /dev/null || true)
fi
if [ -z "$CORE_REF" ]; then
	CORE_REF=$(git ls-remote \
	    "https://github.com/$FORK_ACCOUNT/opnsense-core" refs/heads/master | \
	    awk '{ print $1 }')
fi
if [ -z "$CORE_REF" ]; then
	echo "could not resolve a core ref; pass one with -c" >&2
	exit 1
fi

if [ -z "$DHCP6C_REF" ]; then
	DHCP6C_REF=$(git ls-remote \
	    "https://github.com/$FORK_ACCOUNT/dhcp6c" refs/heads/master | \
	    awk '{ print $1 }')
fi
if [ -z "$DHCP6C_REF" ]; then
	echo "could not resolve a dhcp6c ref; pass one with -t" >&2
	exit 1
fi

if [ ! -d /usr/tools ]; then
	echo ">>> cloning opnsense/tools into /usr/tools"
	git clone https://github.com/opnsense/tools /usr/tools
fi

# undo overrides from a previous run so `make update` can pull cleanly
if [ -d /usr/ports/.git ]; then
	git -C /usr/ports checkout -- opnsense/dhcp6c 2> /dev/null || true
fi
if [ -d /usr/core/.git ]; then
	CORE_BRANCH=$(git -C /usr/core rev-parse --abbrev-ref HEAD)
	if [ "$CORE_BRANCH" != "HEAD" ]; then
		git -C /usr/core reset --hard \
		    "origin/$CORE_BRANCH" 2> /dev/null || true
	fi
fi

echo ">>> fetching source trees for ${SETTINGS} (this is large)"
make -C /usr/tools update SETTINGS="${SETTINGS}"

echo ">>> pointing opnsense/dhcp6c port at $FORK_ACCOUNT/dhcp6c @ $DHCP6C_REF"
PORT_MAKEFILE=/usr/ports/opnsense/dhcp6c/Makefile
awk -v account="$FORK_ACCOUNT" -v ref="$DHCP6C_REF" '
	/^GH_ACCOUNT=/ { print "GH_ACCOUNT=\t" account; next }
	/^GH_TAGNAME=/ { next }
	/^\.include <bsd\.port\.mk>/ { print "GH_TAGNAME=\t" ref }
	{ print }
' "$PORT_MAKEFILE" > "$PORT_MAKEFILE.new"
mv "$PORT_MAKEFILE.new" "$PORT_MAKEFILE"
if ! grep -q "^GH_TAGNAME=" "$PORT_MAKEFILE"; then
	echo "opnsense/dhcp6c port layout changed; cannot apply override" >&2
	exit 1
fi
make -C /usr/ports/opnsense/dhcp6c makesum

echo ">>> setting /usr/core to $FORK_ACCOUNT/opnsense-core @ $CORE_REF"
CORE_BRANCH=$(git -C /usr/core rev-parse --abbrev-ref HEAD)
if [ "$CORE_BRANCH" = "HEAD" ]; then
	CORE_BRANCH=master
fi
git -C /usr/core fetch \
    "https://github.com/$FORK_ACCOUNT/opnsense-core" "$CORE_REF"
git -C /usr/core checkout -B "$CORE_BRANCH" FETCH_HEAD

echo ">>> building '${TARGET}' image for ${SETTINGS}"
make -C /usr/tools "${TARGET}" SETTINGS="${SETTINGS}"

echo ">>> done -- see the opnsense/tools README for image output paths"
