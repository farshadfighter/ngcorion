# NGCorion virtual appliance

One build produces the image and the update package:

| File | For |
|---|---|
| `ngcorion-<version>.ova` | VMware vSphere / ESXi 6.5 or later / Workstation 14 or later (hardware version 13: EFI, Secure Boot, pvscsi, vmxnet3) |
| `ngcorion-<version>.ngcupd` | The signed software update of installed appliances (2.4.0 and later) |

Since 2.5.0 no VHDX or qcow2 is shipped; on Hyper-V or KVM, install with Docker Compose.

The appliance is Ubuntu 24.04 LTS with Docker and the NGCorion containers
already loaded: it needs no internet access to install or run.

## Building

```bash
appliance/build.sh            # output in appliance/output/<version>/
```

The build host needs Docker, [Packer](https://developer.hashicorp.com/packer)
(the qemu plugin is installed by `packer init`), `qemu-system-x86_64`,
`qemu-img`, `xorriso` and Python 3. With `/dev/kvm` the VM part takes
minutes; on a host without it, `PACKER_ACCELERATOR=tcg` works but is much
slower.

| Variable | Default | Purpose |
|---|---|---|
| `BASE_REGISTRY` | `docker.arvancloud.ir` | Where the base images come from (`docker.io` outside Iran) |
| `PYPI_INDEX`, `NPM_REGISTRY` | Iranian PyPI mirror, npmjs | Package mirrors for the backend image |
| `NGCORION_BACKEND_IMAGE` | (build one) | Package an existing backend image, e.g. the one CI built |
| `PACKER_ACCELERATOR` | `kvm` | `tcg` without hardware virtualisation |
| `BASE_IMAGE_URL`, `BASE_IMAGE_CHECKSUM` | Ubuntu 24.04 cloud image | Another cloud-init image, e.g. Debian 13 `genericcloud` |
| `UPDATE_SIGNING_KEY` | (none) | The update signing key (PEM); when set, the signed update package is made too |
| `UPDATE_MIN_FROM` | `2.4.0` | The oldest installed version the package installs over |
| `UPDATE_PACKAGE_PYTHON` | `python3` | A Python with `cryptography` for `scripts/make_update_package.py` |

What happens:

1. The backend image is built (or `NGCORION_BACKEND_IMAGE` is used); Traefik and
   PostgreSQL are pulled; all three are saved into one archive.
2. Packer boots the Ubuntu cloud image under QEMU. A temporary build account
   (random password per build, set through cloud-init) is the only way in.
3. `provision/10-base.sh` updates the OS, installs Docker and the guest tools
   for VMware, KVM and Hyper-V, and switches networking to systemd-networkd.
4. `provision/20-ngcorion.sh` installs the compose bundle under
   `/opt/ngcorion`, loads the images and the console.
5. `provision/30-harden.sh` locks the machine (below) and installs the
   finalizer, which Packer runs last: it removes the SSH server, cloud-init
   and the build account, clears the machine-id and logs, and powers off.
6. `make-ova.sh` converts the disk into the OVA.
7. With `UPDATE_SIGNING_KEY`: `scripts/make_update_package.py` makes
   `ngcorion-<version>.ngcupd` (the backend image and the allow-listed files of
   `/opt/ngcorion` and the system) and its signed manifest files.

### On GitHub

`.github/workflows/appliance.yml` runs the same `build.sh` on a GitHub runner
(with KVM, `BASE_REGISTRY=docker.io`, PyPI and npmjs instead of the Iranian
mirrors) and attaches the result to a **draft** release:

* push a version tag, e.g. `git tag v2.1.2 && git push origin v2.1.2` (the
  tag must match `VERSION` in `app/core/config.py`), or
* Actions → Appliance → Run workflow (the tag defaults to `v<VERSION>`).
* Actions → Release tag → Run workflow with *build_appliance* (it creates the tag
  and starts this build; a tag pushed by a workflow does not start other
  workflows). The release steps are in `docs/RELEASING.md`.

A draft is visible only to people with write access to the repository; publish
it once the images have been tried. GitHub takes at most 2 GiB per release
file, so larger images are uploaded in parts (`*.part00`, `*.part01`, ...);
the release notes give the command to join them (`cat` on Linux/macOS,
`copy /b` on Windows), and `SHA256SUMS` checks the joined files. Docker Hub
credentials in the repository secrets `DOCKERHUB_USERNAME` /
`DOCKERHUB_TOKEN` are used when present (they avoid Docker Hub's anonymous
pull limit); the build works without them.

## First start

Open the VM's console after the first power-on. The setup asks for:

- host name
- management interface, DHCP or a static address (address/prefix, gateway, DNS)
- NTP servers
- the password of the web administrator `admin` (changed at first login)

The license server is not asked for: it is always `lic.ngcorion.com`, built
into NGCorion. The setup checks that the appliance can reach it (DNS, port
443, a publicly trusted certificate) and says what to fix if not, without
stopping; the menu can check again later.

Nothing changes until the summary is confirmed. Then the appliance writes its
network settings, generates its own secrets (`SECRET_KEY`, the database
password) and a self-signed web certificate, starts NGCorion, creates the
administrator, and shows the web address. The license is activated on the
first page of the web interface.

On vSphere the same values can be given on the "Deploy OVF Template" screen.
When host name and admin password are filled in there, the first start runs
unattended.

## The console

After the first start, the console shows the status (with the disk usage and
SSH) and a menu: network, host name, NTP, a check of the connection to the
license server, using the whole disk, SSH access, Docker's internal address range,
performance (worker processes and database connections), the software update status,
restart, the application log, resetting the web administrator's password, reboot and shut down. There
is no shell and no
login prompt on any terminal; Ctrl-C only returns to the menu.

## Locked down

- SSH is off until turned on from the console ("SSH access"). Then one
  account, `ngcadmin`, gets the console menu and nothing else: sshd's
  ForceCommand runs it through sudo (that one command, no arguments), and
  replaces any command, shell or subsystem (no sftp/scp); no forwarding or
  tunnels; no root login. Password (the admin password rules) and/or public
  keys (ed25519, ECDSA, RSA 3072+), optionally limited to source networks;
  five wrong passwords lock the account for 15 minutes (pam_faillock). Every
  session and every menu action is logged (facility auth). The host keys are
  made when SSH is first turned on, per machine.
- No accounts with a password (but the SSH account's, when one is set), root locked.
- No getty on any virtual terminal or the serial line; Ctrl-Alt-Del disabled.
- GRUB: no menu, no recovery entries, and the entries cannot be edited (the
  GRUB password is random per build and discarded), which closes the
  `init=/bin/sh` route to a root shell.
- Every deployed appliance creates its own machine-id, SSH-free identity,
  secrets and certificate on first boot; nothing secret is in the image.
- The OVA enables EFI with Secure Boot (Ubuntu's signed boot chain).

## Docker's internal address range

Docker's own defaults (docker0 on 172.17.0.0/16, NGCorion's network on 172.18.0.0/16) are
ordinary company addresses, and a device in them could not be reached from the appliance: the
packets stayed on the internal bridge. Since 2.5.1 Docker gets a block of its own, by default
100.127.248.0/21 (RFC 6598 shared space): docker0 100.127.248.0/24, NGCorion's network
100.127.249.0/24, the rest for Docker. ngcorion-docker-net.service writes it into
/etc/docker/daemon.json before Docker starts (keeping any other setting there), and
ngcorion.service makes NGCorion's network again when it lies outside the block (data volumes
stay). An appliance updated from 2.5.0 moves at its next start: restart it once. When the site
uses that block, choose another (/16 to /22, private or 100.64.0.0/10) with the console's
"Docker's internal address range"; NGCorion stops for a minute or two.

## The disk

The image's disk is 60 GB. Enlarge the virtual disk in the hypervisor (remove
snapshots first on ESXi): at the next start ngcorion-growdisk.service grows
the system partition and its filesystem online (growpart, resize2fs), or at
once with the console's "Use the whole disk (after enlarging it)". A second
disk is not used.

Not done yet: an encrypted disk tied to the license and a read-only root
filesystem.

## Software updates

From 2.4.0 an appliance is updated in place from the web interface
(Administration > Backup and software update > Software update), online from
the public release repository `falizadeh/ngcorion-releases` on
git.ngcorion.com or by uploading the `.ngcupd` file. Older appliances are
replaced by a new image once (admin guide, section 11.2).

* The web application (UID 10001) verifies the package's signature, keeps it
  in `/var/lib/ngcorion-update/packages` and writes a request there; it cannot
  install anything itself.
* `ngcorion-updater.service` (root, `python3 -m ngcorion_appliance updater`)
  reads the request, verifies the signature and every checksum again with its
  own copy of the key (`update_keys.py`, checked with `openssl`), and installs:
  a backup (pg_dump, `/opt/ngcorion`, the current image tagged
  `ngcorion/backend:before-update`, kept in `/var/lib/ngcorion-updater`, root
  only), the new image, the allow-listed files (`update.py`, `allowed()`),
  `docker compose up`, then a health and version check. A failure, or a new
  version that is not healthy within 25 minutes, puts the previous version and
  its database back; so does a restart in the middle of an update.
* "Go back to version" restores the state before the last update (one step).
* The console's "Software update status" shows the installer's state and the
  last updates; `journalctl -u ngcorion-updater` has the details.

Publishing: the appliance workflow makes the package with the signing key held
only in the repository secret `UPDATE_SIGNING_KEY`; Actions > "Publish update to
customers" puts a published release's package on git.ngcorion.com
(`docs/RELEASING.md`).

## Code

`ngcorion_appliance/` (Python standard library only, runs on the appliance):

| Module | |
|---|---|
| `settings.py` | what can be configured, and its validation |
| `render.py` | the files those settings become (networkd, hosts, timesyncd, `.env`) |
| `ovf.py` | reading vCenter's OVF properties |
| `system.py` | applying settings to the machine; the license server connection check |
| `wizard.py` | the first-start questions and the setup sequence |
| `console.py` | the menu |
| `dockernet.py` | Docker's internal address range (daemon.json, NGCorion's network) |
| `update.py`, `update_keys.py` | the software update installer and the keys it trusts |

Tests: `tests/test_appliance.py` and `tests/test_appliance_update.py` (part of the normal pytest run).
