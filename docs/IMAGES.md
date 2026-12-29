# Image library and installation templates

Open **Images & ISOs → Import image**. Pick a template, review its publisher
link and checksum, and choose **Begin import**. No image downloads on upgrade.
The library verifies each file before making it available in **Create VM**.

| x86_64 template | Installation path | Source and integrity |
| --- | --- | --- |
| Ubuntu 24.04 LTS | Cloud-init | [Canonical SHA-256](https://cloud-images.ubuntu.com/releases/noble/release-20261213/SHA256SUMS) |
| Debian 13 GenericCloud | Cloud-init | [Debian SHA-512](https://cloud.debian.org/images/cloud/trixie/20261217-2695/SHA512SUMS), see below |
| Debian 13.8 netinst | Interactive ISO, network required | [Debian SHA-256](https://cdimage.debian.org/debian-cd/13.8.0/amd64/iso-cd/SHA256SUMS) |
| AlmaLinux 9.9 | Cloud-init | [AlmaLinux checksums](https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/CHECKSUM) |
| Rocky Linux 9.9 | Cloud-init | [Rocky Linux checksum](https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base-9.9-20261112.0.x86_64.qcow2.CHECKSUM) |
| Fedora Cloud 45 | Cloud-init | [Fedora release metadata](https://fedoraproject.org/releases.json) |
| CentOS Stream 10 | Cloud-init, guest CPU needs x86-64-v3 | [CentOS checksum](https://cloud.centos.org/centos/10-stream/x86_64/images/CentOS-Stream-GenericCloud-10-20261215.0.x86_64.qcow2.SHA256SUM) |
| Windows Server 2025 | Interactive or unattended | [Microsoft evaluation media](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2025) or licensed ISO |
| Windows 11 and 10 | Interactive or unattended | [Microsoft Windows 11](https://www.microsoft.com/en-us/software-download/windows11), [Windows 10](https://www.microsoft.com/en-us/software-download/windows10ISO) |
| VirtIO Windows | Driver disc | [VirtIO for Windows project](https://github.com/virtio-win/virtio-win-pkg-scripts) |

## Integrity and availability

Linux presets use release-specific HTTPS URLs and SHA-256 values embedded in
[the catalog](../src/routes/api/image_templates.json). Remote imports retain
the public-address checks, DNS pinning, redirect validation and 16 GiB limit.
Uploaded or local copies of a preset must match the same digest. The Debian
cloud image publisher supplies SHA-512. The catalog's SHA-256 was calculated
from the exact 341,835,776-byte QCOW2 while checking its SHA-512 against the
publisher's manifest.

For **Custom image or ISO**, use a supported raw or QCOW2 disk with the
matching cloud provisioner, or choose manual installation for a bootable ISO.
Use a trusted publisher checksum, including for local imports. Verify publisher
signatures separately when available. Vexa checks the file hash and does
not perform a live GPG key lookup. A digest calculated only from a file of
unknown origin cannot establish its authenticity.

If a publisher removes a build or redirects to a non-HTTPS mirror, import an
identical local copy with the same pin, or verify a newer release independently
and import it as a custom image. Do not substitute bytes behind an existing
overlay. Failed verification leaves the image unavailable. Existing disks
continue to depend on their original backing files.

## Windows setup

Supply a licensed ISO or an authorized evaluation copy and its trusted SHA-256.
Review Microsoft's edition, support, evaluation expiry and activation terms.
Standard Windows 10 support ended in October 2025. For Windows 11 use a
compatible CPU with at least two vCPUs, 4 GiB RAM, a 64 GiB disk, UEFI,
Secure Boot capability and TPM 2.0.

For unattended installation, import signed drivers via the **VirtIO Windows
driver ISO** template first. Supply the trusted checksum for that release.
Then select a Windows template, choose the verified driver disc and enter
the installation image index matching your edition in `install.wim` or
`install.esd`. Do not assume the same index across ISOs. Setup expects
`viostor`, `NetKVM` and `vioserial` drivers under `2k25`, `w11` or `w10` for
the corresponding OS and `amd64` architecture. The host requires `7z` and
`genisoimage`. Vexa checks the pinned driver file again before extracting
the setup files. Use interactive setup over VNC if media layout, driver
signature or edition compatibility is uncertain. This template does not
assert that Vexa Guest Tools or signed serial drivers are already installed.

## API

`GET /api/v1/isos` requires `isos:read`. It returns `templates` separately
from installed catalog `items`. The authenticated JSON import
(`POST /api/v1/isos`) and multipart upload (`POST /api/v1/isos/upload`)
accept an optional `template_id` alongside existing fields. Both require
`isos:write`. Send the selected SHA-256 as `checksum_sha256` in JSON or
`sha256` in multipart data. Windows unattended setup also requires
`isos:read`, a verified `driver_image_id` and `windows_image_index` from
1 through 64. Omit both fields for manual installation. The server derives
the installation mode, architecture, family, version and provisioning
metadata from the preset. For JSON imports, finish with
`POST /api/v1/isos/{id}/verify`. Existing entries are unchanged.
