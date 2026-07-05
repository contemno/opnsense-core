# dhcp6c upstream for this fork

This fork of opnsense/core emits the dhcp6c `allow-missing` keyword for
tracked interfaces marked "Dynamic device" (see the track6/idassoc6
settings in `src/www/interfaces.php`). The stock WIDE-DHCPv6 client
rejects that keyword as a configuration error, so the dhcp6c package
for systems running this core must be built from the fork that
implements it:

**https://github.com/contemno/dhcp6c**

No change to this repository's package metadata is needed for that:
`Mk/version.mk` depends on the package *name* `dhcp6c`, and the fork
builds under the same name and port origin (`opnsense/dhcp6c`). What
changes is where the port's source comes from — the tooling here points
the port's `GH_ACCOUNT`/`GH_TAGNAME` at the fork and regenerates
`distinfo`, the same convention documented in the fork's own
`build/README.md`.

There are three ways to consume it, from lightest to heaviest:

| Path | Where it runs | Use it for |
|---|---|---|
| CI artifacts of [contemno/dhcp6c](https://github.com/contemno/dhcp6c) | GitHub Actions (FreeBSD VM) | hands-off `.pkg` builds; every push to that repo's `master` uploads a package artifact |
| `build/build-dhcp6c.sh` | any FreeBSD VM/jail of the matching major version | one-shot local package builds pinned to the fork |
| `build/build-image.sh` | a beefy FreeBSD builder | complete firmware images with this core fork *and* the dhcp6c fork baked in |

## Package build

On any FreeBSD system matching the target OPNsense base (OPNsense 26.1
= FreeBSD 14.x):

```sh
pkg install -y git
git clone https://github.com/contemno/opnsense-core && cd opnsense-core

# fork master against the opnsense/ports master tree:
sh build/build-dhcp6c.sh

# pin the ports tree to a release tag and dhcp6c to a specific commit:
sh build/build-dhcp6c.sh -b 26.1.11 -t <commit>

ls artifacts/          # -> dhcp6c-*.pkg
```

Note the `opnsense/ports` repository has no `stable/*` branches;
releases are tags like `26.1.11` (plus `master`).

### Installing on the target box

```sh
cp /usr/local/sbin/dhcp6c /usr/local/sbin/dhcp6c.orig   # once, for rollback
pkg add -f dhcp6c-*.pkg
pkg lock dhcp6c        # optional: pin against pkg operations while testing
```

An OPNsense system update can still replace the binary; for permanent
use, build your firmware from the image path below.

## Full firmware image

```sh
sh build/build-image.sh 26.1 vga
```

Thin wrapper around [opnsense/tools](https://github.com/opnsense/tools):
`make update` pulls the OPNsense src/ports/core/plugins trees (many GB),
then the script applies the fork overrides — the checked-out
`/usr/ports/opnsense/dhcp6c` port is pointed at contemno/dhcp6c and
`/usr/core` is set to this repository's commit (which must be pushed,
since the builder fetches it from GitHub) — before building the
requested image target. Plan for a dedicated FreeBSD builder, tens of
GB of disk, and hours of runtime.

Both overrides are undone and reapplied on every run, so the script can
be re-run after upstream trees move. Use `-t`/`-c` to pin the dhcp6c
and core refs explicitly instead of the branch heads.
