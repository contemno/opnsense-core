#!/bin/sh
#
# Build the dhcp6c package from this fork's dhcp6c upstream,
# https://github.com/contemno/dhcp6c, via the opnsense/ports tree.
#
# Runs on any FreeBSD system (VM, jail, OCI container, CI guest) as
# root.  The toolchain (cc, make, lex, yacc) ships in the FreeBSD base
# system; the ports framework builds or installs anything else it
# needs.
#
# usage: build-dhcp6c.sh [-a gh-account] [-b ports-branch]
#                        [-t gh-tag-or-commit] [-o outdir]
#
#   -a  GitHub account owning the dhcp6c fork   (default: contemno)
#   -b  opnsense/ports branch or tag            (default: master)
#   -t  tag or full commit hash to build        (default: current
#       master head of the -a account's dhcp6c repository)
#   -o  directory to copy the built .pkg into   (default: ./artifacts)
#
# The stock opnsense/dhcp6c port pins GH_ACCOUNT=opnsense; this script
# points GH_ACCOUNT/GH_TAGNAME at the fork instead and regenerates
# distinfo with `make makesum` so fetch checksums match.

set -eu

PORT=opnsense/dhcp6c
PORTS_BRANCH=master
PORTS_DIR=/usr/ports
DHCP6C_ACCOUNT=contemno
DHCP6C_REF=
OUT=./artifacts

while getopts a:b:o:t:h opt; do
	case $opt in
	a) DHCP6C_ACCOUNT=$OPTARG ;;
	b) PORTS_BRANCH=$OPTARG ;;
	o) OUT=$OPTARG ;;
	t) DHCP6C_REF=$OPTARG ;;
	h|*) sed -n '2,22p' "$0"; exit 1 ;;
	esac
done

# resolve OUT before we cd anywhere
case $OUT in
/*) ;;
*) OUT="$(pwd)/$OUT" ;;
esac
mkdir -p "$OUT"

if [ -z "$DHCP6C_REF" ]; then
	DHCP6C_REF=$(git ls-remote \
	    "https://github.com/$DHCP6C_ACCOUNT/dhcp6c" refs/heads/master | \
	    awk '{ print $1 }')
	if [ -z "$DHCP6C_REF" ]; then
		echo "could not resolve master of $DHCP6C_ACCOUNT/dhcp6c" >&2
		exit 1
	fi
	echo ">>> resolved $DHCP6C_ACCOUNT/dhcp6c master to $DHCP6C_REF"
fi

if [ ! -d "$PORTS_DIR/Mk" ]; then
	echo ">>> cloning opnsense/ports ($PORTS_BRANCH) into $PORTS_DIR"
	git clone --depth 1 -b "$PORTS_BRANCH" \
	    https://github.com/opnsense/ports "$PORTS_DIR"
fi

MAKE_ARGS="BATCH=yes GH_ACCOUNT=$DHCP6C_ACCOUNT GH_TAGNAME=$DHCP6C_REF"

cd "$PORTS_DIR/$PORT"

echo ">>> regenerating distinfo for $DHCP6C_ACCOUNT/dhcp6c @ $DHCP6C_REF"
make $MAKE_ARGS makesum

echo ">>> building $PORT"
make $MAKE_ARGS package

# `make package` writes the .pkg to ${WRKDIR}/pkg; ${PKGFILE} points into a
# ${PACKAGES} repository that is only populated when that directory already
# exists, so query the always-present workdir copy instead.
PKGFILE=$(make $MAKE_ARGS -V WRKDIR_PKGFILE)
cp "$PKGFILE" "$OUT"/
echo ">>> built: $OUT/$(basename "$PKGFILE")"
