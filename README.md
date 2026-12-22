<div align="center">

# 🔑 luksmith

**Org-grade disk encryption management for Ubuntu: BitLocker + Intune parity for LUKS.**
TPM2 auto-unlock, end-to-end encrypted recovery-key escrow, audited retrieval and compliance, self-hosted.

[![Release](https://img.shields.io/github/v/release/cdmx-in/luksmith?logo=github&color=2563eb)](https://github.com/cdmx-in/luksmith/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/cdmx-in/luksmith/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white)](https://github.com/cdmx-in/luksmith/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-22c55e)](LICENSE)
[![Ubuntu](https://img.shields.io/badge/Ubuntu-22.04%20%7C%2024.04-e95420?logo=ubuntu&logoColor=white)](#-install)
[![Fedora / RHEL](https://img.shields.io/badge/Fedora%20%2F%20RHEL-supported-51a2da?logo=fedora&logoColor=white)](#-install)
[![Agent](https://img.shields.io/badge/agent-Python%20(stdlib%20only)-3776ab?logo=python&logoColor=white)](agent/luksmith.py)
[![Server](https://img.shields.io/badge/server-Go%20%7C%20Python-00add8?logo=go&logoColor=white)](#-install)
[![Portal](https://img.shields.io/badge/portal-React-61dafb?logo=react&logoColor=black)](ui)

[🌐 cdmx.in](https://cdmx.in) · [🐞 Issues](https://github.com/cdmx-in/luksmith/issues) · [📦 Releases](https://github.com/cdmx-in/luksmith/releases) · [🧪 Hardware test](HARDWARE-TEST.md)

[✨ Features](#-features) · [🧩 How it works](#-how-it-works) · [📦 Install](#-install) · [🚀 Quick start](#-quick-start) · [🔒 Security model](#-security-model)

</div>

---

BitLocker gives Windows fleets TPM auto-unlock, recovery keys escrowed to a portal, helpdesk retrieval with audit trails, and compliance reporting. Linux fleets get LUKS: excellent encryption, and none of the management. Every TPM tool stops at *"here's your recovery key, store it somewhere safe"*; every escrow tool ignores the TPM entirely; the only mainstream product that escrows LUKS keys at all paywalls it.

**luksmith is the missing piece:** a zero-dependency agent + self-hosted portal that does what BitLocker does, for Ubuntu.

## ✨ Features

| | Feature | What you get |
|---|---|---|
| 🔓 | **TPM2 auto-unlock** | No passphrase prompt at boot, bound to PCR 7 |
| 🔐 | **Recovery-key escrow** | Unique key per machine, encrypted on the device to your org RSA public key |
| 🚦 | **Escrow-first** | TPM unlock is only enabled after the recovery key is safely stored |
| 🩺 | **Boot classification** | Did the TPM unlock it, or did a human type a secret? Reported to the portal |
| 🔁 | **PCR-drift auto re-bind** | Firmware changes are detected and the binding is repaired |
| 🕵️ | **Audited retrieval** | Every reveal needs a reason and lands in an append-only audit log |
| 👥 | **Roles, SSO, two-person release** | owner / admin / helpdesk / auditor, plus optional second-admin approval |
| 🌐 | **No TPM? Tang mode** | Network-bound unlock on your corporate network |
| 🪟 | **Intune compliance** | Non-compliant until escrow has happened |
| 🆓 | **Free & open source** | MIT license, self-hosted, you own the keys |

<details>
<summary><b>⚖️ How luksmith compares</b></summary>

<br>

| Capability | BitLocker + Intune | Fleet (Premium 💰) | clevis | sectpmctl | Ubuntu snap-FDE | **luksmith** |
|---|---|---|---|---|---|---|
| TPM2 auto-unlock on startup | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ |
| Recovery key auto-escrow to portal | ✅ | ✅ | ❌ | ❌ | ❌ | ✅ |
| Server never sees plaintext key | ❌ | ❌ | — | — | — | ✅ (E2E RSA-OAEP) |
| Escrow-first gating (no unlock until key is safe) | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ |
| Boot classification (TPM ok vs fallback typed) | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ |
| PCR-drift detection + auto re-enroll | ✅ | ❌ | manual | ✅ | ✅ | ✅ |
| Audited key retrieval with mandatory reason | ✅ | partial | — | — | — | ✅ |
| Works on stock Ubuntu (GRUB + initramfs-tools) | — | ✅ | ✅ | ✅ | new installs only | ✅ |
| Free & open source | ❌ | ❌ | ✅ | ✅ | ✅ | ✅ |

</details>

<details>
<summary><b>💡 Why this exists</b></summary>

<br>

Four facts make this project necessary:

1. **A shared LUKS passphrase is a fleet-wide single point of failure.** LUKS itself only gives you *a* passphrase, so orgs do the obvious thing at scale: set one common unlock passphrase across every machine. The day it leaks (a departing admin, a support ticket, a sticky note), *every* disk in the fleet is decryptable and there's no way to know which were touched. Encryption control fails completely, silently, everywhere at once. luksmith removes the shared secret entirely: enroll mints a **unique** recovery key per machine, escrows it end-to-end encrypted, and binds TPM auto-unlock so nobody ever types or shares a passphrase at boot. A leak is now one machine, rotatable (`luksmith rotate`) and audited, not the whole fleet.
2. **Stock Ubuntu can't TPM-unlock its root disk with systemd alone.** `systemd-cryptenroll --tpm2-device=auto` *succeeds*, then the boot prompt ignores it, because Ubuntu's initramfs-tools doesn't understand TPM2 tokens ([LP #1980018](https://bugs.launchpad.net/ubuntu/+source/cryptsetup/+bug/1980018), deliberately unfixed). Working auto-unlock on stock installs needs clevis plus an initramfs fix luksmith applies for you.
3. **You cannot store Linux keys in Intune/Entra.** The BitLocker key store is read-only via Graph; its write path is welded to the Windows MDM stack. Intune can only *check* Linux encryption compliance. So the portal has to be yours, and luksmith ships it.
4. **Nobody combines enrollment and escrow.** Fleet escrows but won't touch the TPM (and it's Premium-only). clevis/sectpmctl do TPM but have no server. luksmith does both, in the right order.

</details>

---

## 🧩 How it works

```mermaid
flowchart LR
    subgraph laptop [Ubuntu machine]
        A[luksmith agent] -->|systemd-cryptenroll| RK[recovery-key keyslot]
        A -->|clevis luks bind, PCR 7| TPM[TPM2 auto-unlock keyslot]
        A --> C[compliance.json]
    end
    subgraph portal [luksmith-server, self-hosted]
        K[(ciphertext store)] --- AU[append-only audit log]
        D[dashboard + REST API]
    end
    A -->|"recovery key encrypted to org RSA public key"| K
    C -->|custom compliance script| I[Microsoft Intune]
    H[helpdesk admin] -->|"reveal (reason required, audited)"| D
    H -->|org private key, offline| DEC[decrypt]
```

> [!IMPORTANT]
> **The enrollment order is the product.** `luksmith enroll`:
>
> 1. 🔑 Generates a recovery key into a real LUKS2 keyslot (`systemd-cryptenroll --recovery-key`). It works at any passphrase prompt, on any Ubuntu.
> 2. 🔐 Encrypts it to your org's RSA public key (`openssl pkeyutl`, RSA-OAEP/SHA-256) and escrows the **ciphertext** to the portal. The server, the network, and a database backup thief never see a usable key; decryption requires the org private key, which stays with your admins.
> 3. 🔓 **Only after escrow succeeds** does it bind TPM auto-unlock (BitLocker's escrow-first semantics: a machine can never end up conveniently unlocked but unrecoverable).
> 4. 📍 Records a PCR 7 baseline for drift detection.

After every boot, `luksmith verify` (systemd timer) classifies the boot (did the TPM unlock it, or did a human have to type a secret?) by test-unsealing against *current* PCRs, detects PCR drift, re-binds automatically (`clevis luks regen`), and checks in to the portal.

---

## 📦 Install

luksmith has two parts: a **portal** you host once, and an **agent** on every machine.

### 🖥️ Portal (your server)

| | Option | How |
|---|---|---|
| 🐳 | **Docker Compose** | `docker compose up -d`, see [Quick start](#-quick-start) |
| 📦 | **Static binary** (Go, no runtime at all) | Grab `luksmith-server-linux-amd64` + `luksmith-ui.tar.gz` from [releases](https://github.com/cdmx-in/luksmith/releases), then `./luksmith-server-linux-amd64 --ui-dir dist --admin-token ... --enroll-secret ...` |
| 🐍 | **Zero-dependency Python** | `python3 server/luksmith_server.py --admin-token ... --enroll-secret ...` |

Same API and database either way. Put TLS in front (Caddy/nginx) or pass `--tls-cert/--tls-key`.

### 💻 Agent (each machine, disk already LUKS-encrypted)

| | Distro | How |
|---|---|---|
| 🟠 | **Ubuntu 22.04 / 24.04**: apt repo | `curl -fsSL https://cdmx-in.github.io/luksmith/setup.sh \| sudo sh` then `sudo apt install luksmith`. Updates arrive via normal `sudo apt upgrade` |
| 🟠 | **Ubuntu**: `.deb` | Grab `luksmith.deb` from [releases](https://github.com/cdmx-in/luksmith/releases), then `sudo apt install ./luksmith.deb` |
| 🔵 | **Fedora / RHEL / Rocky / AlmaLinux**: RPM | Install the RPM from [releases](https://github.com/cdmx-in/luksmith/releases) with `sudo dnf install ./luksmith-*.noarch.rpm`, or build it from a checkout with `rpmbuild -bb packaging/luksmith.spec` |
| ⚪ | **From a checkout** | `sudo ./install.sh` |

> [!NOTE]
> On Fedora/RHEL, luksmith auto-detects the distro and defaults to `--mode systemd` (RHEL-family ships dracut, so the native TPM path works with no clevis workaround), running `dracut --force` after enrollment so the token is picked up next boot.

> [!WARNING]
> The apt `setup.sh` adds a signed repo. If the signing key can't be downloaded, it prints a warning and falls back to an **unsigned** `[trusted=yes]` repo, where apt will not verify packages. Only continue if you accept that risk.

---

## 🚀 Quick start

### Step 1 · One-time org keypair

Run this on an admin workstation, **not** the server.

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out org_private.pem
openssl pkey -in org_private.pem -pubout -out org_public.pem
```

> [!IMPORTANT]
> `org_private.pem` decrypts every escrowed key. Keep it offline (password manager / HSM). Only `org_public.pem` gets distributed.

### Step 2 · Start the portal

```bash
git clone https://github.com/cdmx-in/luksmith && cd luksmith
LUKSMITH_ADMIN_TOKEN=$(openssl rand -hex 32) \
LUKSMITH_ENROLL_SECRET=$(openssl rand -hex 16) \
docker compose up -d
```

> [!WARNING]
> Terminate TLS in front of the portal (Caddy/nginx/Traefik) or mount certs and add `--tls-cert/--tls-key`. The database holds only RSA ciphertext, but tokens still deserve TLS.

The web portal at `https://your-server:8443/` is a React admin UI: token login, device fleet with boot/escrow health, audited key reveals, rotation, audit log. Other ways to run it are in [Install](#-install).

### Step 3 · Enroll each machine (Ubuntu 22.04/24.04)

```bash
curl -fsSL https://cdmx-in.github.io/luksmith/setup.sh | sudo sh   # adds the apt repo + keyring
sudo apt install luksmith
sudo luksmith enroll --server https://YOUR-PORTAL:8443 \
  --org-pubkey /etc/luksmith/org_public.pem --enroll-secret YOUR-SECRET
```

Enroll prompts once for the existing LUKS passphrase, then: recovery key created → escrowed → TPM auto-unlock bound → PCR baseline stored. **Next reboot: no passphrase prompt.**

### 🆘 Recovering a machine

Lost laptop, departed employee, broken TPM:

1. Click **Reveal** in the portal (reason mandatory, audited).
2. Decrypt on the admin workstation with `org_private.pem`.
3. Type the recovery key at the normal boot prompt.

---

## 🧰 Agent commands

The agent needs root for everything except `status`. A systemd timer runs `luksmith verify` shortly after boot and daily thereafter.

| Command | What it does |
|---|---|
| `luksmith status` | Report LUKS/TPM/enrollment state as JSON |
| `luksmith enroll` | Recovery key + escrow + TPM auto-unlock |
| `luksmith verify` | Post-boot: classify boot, detect PCR drift, re-enroll. `--no-regen` reports only, never rebinds |
| `luksmith rotate` | Replace and re-escrow the recovery key |
| `luksmith suspend` | Add a temporary PCR-less TPM slot before a risky reboot ([details](#-tpm-modes)) |
| `luksmith check-updates` | Warn about pending PCR-breaking firmware updates. `--suspend` also suspends |

<details>
<summary><b>🚩 <code>luksmith enroll</code> options</b></summary>

<br>

| Option | What it does | Default |
|---|---|---|
| `--server` | Portal URL, e.g. `https://keys.example.com` | — |
| `--org-pubkey` | Path to the org RSA public key (PEM) | — |
| `--enroll-secret` | Shared enrollment secret | — |
| `--device` | LUKS device | auto-detected if single |
| `--mode` | `clevis`, `systemd` or `tang` (see [TPM modes](#-tpm-modes)) | follows the distro |
| `--tang-url` | Tang server URL, required for `--mode tang` | — |
| `--pcrs` | PCR list to bind | `7` |
| `--unlock-key-file` | Existing passphrase file (non-interactive) | — |
| `--no-tpm` | Escrow only, skip TPM auto-unlock | ⚪ off |
| `--with-pin` | Require a PIN at boot in addition to the TPM (systemd mode only; the PIN prompt is interactive) | ⚪ off |

`verify`, `rotate`, `suspend` and `check-updates` also accept `--unlock-key-file` for non-interactive use.

</details>

---

## 🔧 TPM modes

| Mode | When | How |
|---|---|---|
| 🟢 `--mode clevis` | Default on Debian/Ubuntu (GRUB + initramfs-tools) | `clevis luks bind` on PCR 7 + the `tss`-user initramfs hook luksmith installs (works around the packaging gap that breaks TPM at early boot) |
| 🔵 `--mode systemd` | Default on Fedora/RHEL (dracut); also Ubuntu ≥25.10 or non-root data volumes | Native `systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=7` |
| 🟣 `--mode tang` | **Machines with no TPM** (BitLocker's TPM-less mode): auto-unlock on the corp network | `clevis luks bind … tang` against your Tang server; needs `--tang-url`. Off-network falls back to the recovery-key prompt (graceful) |
| ⚪ `--no-tpm` | Servers/VMs where you want escrow-only | Recovery key + escrow only; passphrase prompt remains |

The default follows the distro (`/etc/os-release`); `--mode` always overrides.

> [!NOTE]
> PCR policy is **7 only** (Secure Boot certificates) by default. Routine kernel/GRUB updates don't change it, so there are no recovery prompts after `apt upgrade`. What *does* change it (Secure Boot toggles, dbx/firmware updates): `luksmith check-updates` flags pending fwupd updates marked `affects-fde` before you reboot, and `verify` re-binds automatically after (pass `--unlock-key-file` to let it rebind from scratch when the old binding can't unseal at all).

<details>
<summary><b>🌐 No TPM? Use Tang mode</b></summary>

<br>

Just as BitLocker unlocks TPM-less machines with a USB startup key or boot PIN, luksmith unlocks them by *network presence*: [clevis](https://github.com/latchset/clevis) mints a **unique random key per machine** split against a [Tang](https://github.com/latchset/tang) server (a tiny stateless daemon: `apt install tang`, one systemd socket), so a machine auto-unlocks only on your network and never shares a passphrase. Off-network it falls back to the escrowed recovery key. Run one Tang server beside the portal, then:

```bash
sudo luksmith enroll --server https://YOUR-PORTAL:8443 \
  --org-pubkey /etc/luksmith/org_public.pem --enroll-secret YOUR-SECRET \
  --mode tang --tang-url http://YOUR-TANG:80
```

There are no PCRs to drift, so Tang machines never get a post-firmware-update recovery prompt. `verify` reports these boots as `tang_unlock_ok` (portal: *Network unlock*), never `tpm_unlock_ok`: a Tang machine has no TPM, and the portal should say which of the two unlock paths a device actually depends on.

</details>

<details>
<summary><b>⏸️ Suspend (BitLocker-style, one reboot)</b></summary>

<br>

Firmware updates rewrite PCR 7 and break TPM auto-unlock on the next boot. Before a risky reboot:

```bash
sudo luksmith suspend            # or: sudo luksmith check-updates --suspend
```

This adds a *temporary* TPM slot with no PCR policy, so the machine still auto-unlocks after the update. On the next `luksmith verify`, once the boot is verified and any PCR drift is rebound, the temporary slot is removed automatically. Suspension lasts exactly one reboot, like BitLocker's `Suspend-BitLocker`. `check-updates --suspend` chains detection and suspension (and still exits 2 so schedulers notice).

</details>

<details>
<summary><b>📟 TPM + PIN</b></summary>

<br>

```bash
sudo luksmith enroll --mode systemd --with-pin ...
```

Boot then requires the TPM state *and* a PIN (prompted by systemd): BitLocker's TPM+PIN equivalent. 📌 **systemd mode only.** clevis has no PIN support and the agent refuses the combination.

</details>

<details>
<summary><b>🧪 Software TPM (swtpm)</b></summary>

<br>

A set `TPM2TOOLS_TCTI` counts as a present TPM: tpm2-tools and clevis honor it, so the whole clevis lifecycle runs against `swtpm socket --tpm2` (use `sudo -E` to keep the variable). CI's `tpm-integration` job uses exactly this to prove enroll → verify → PCR drift → auto-rebind on every push.

</details>

---

## 🏢 Portal admin & integrations

### 👥 Admin accounts, roles & approvals

The master `--admin-token` still works as a superuser, but the portal also supports named admin accounts with roles, SSO, and two-person key release.

| Role | Can do |
|---|---|
| 🔴 `owner` | Manage admins + everything |
| 🟠 `admin` | Rotate, request + approve reveals |
| 🔵 `helpdesk` | Request reveals only |
| ⚪ `auditor` | Read-only devices + audit log |

Create accounts in the UI's **Admins** tab or `POST /api/v1/admins`.

- **🔑 SSO:** put the portal behind an auth proxy (oauth2-proxy / Authelia). With `--trust-proxy` + `--proxy-shared-secret`, luksmith maps the proxy-asserted email and groups to a role (`--sso-group-map`): any IdP, no OIDC code in the server. Proxy headers are ignored unless the shared secret matches.
- **🤝 Two-person release:** with `--require-approval`, a reveal becomes a *request*. A second admin (never the requester) must approve it in the **Approvals** tab before the key is shown. Every request, approval, denial, and release is audited with both parties named.

### 🪟 Intune integration

Intune can't hold the key, but it can *enforce that escrow happened*:

1. Upload [`integrations/intune/luksmith-discovery.sh`](integrations/intune/luksmith-discovery.sh) as a Linux custom-compliance script (it runs unprivileged and reads only the non-secret `compliance.json`).
2. Attach [`luksmith-compliance-rules.json`](integrations/intune/luksmith-compliance-rules.json) to a compliance policy.
3. Devices without an escrowed key go non-compliant → Conditional Access does the rest. Helpdesk pivots from the Intune device page to your luksmith portal for the actual key.

<details>
<summary><b>📝 Recovery-key pointer in Intune device notes</b></summary>

<br>

Intune can't *store* the Linux key, but it can point to it. [`integrations/intune/luksmith-graph-notes.py`](integrations/intune/luksmith-graph-notes.py) stamps a **pointer** (the portal deep-link `https://PORTAL/#device=<id>` plus escrow key id) into each device's writable `managedDevice.notes` field via the beta Graph API, so helpdesk can pivot from the Intune device page straight to the portal. The key and ciphertext never leave the portal.

```sh
python integrations/intune/luksmith-graph-notes.py \
    --from-portal https://YOUR-PORTAL:8443 --portal-token "$LUKSMITH_ADMIN_TOKEN"
```

Requires an Entra app with `DeviceManagementManagedDevices.ReadWrite.All` (application permission, admin-consented); auth is client-credentials OAuth2. The pointer lives in an idempotent `[luksmith]…[/luksmith]` block so re-runs update in place; `--dry-run` previews without calling Graph. See [`integrations/intune/README-graph.md`](integrations/intune/README-graph.md).

</details>

---

## 🔒 Security model

| | Principle | Details |
|---|---|---|
| 🔐 | **E2E encryption** | Keys are encrypted on the device to the org public key; the server stores ciphertext only. Compromising the server or its backups yields nothing usable without the org private key. |
| 🚦 | **Escrow-first** | TPM convenience is never enabled before the recovery path is durably stored. |
| 🕵️ | **Audited retrieval** | Every reveal requires a reason and lands in an append-only audit log; so do enrollments and escrows. |

The same escrow-first ordering governs `rotate`: mint → escrow → *then* wipe the old recovery slot, so a failed escrow leaves the previous (escrowed) key working rather than a keyslot whose key nobody holds. A slot minted by a failed attempt is reclaimed on the next run, superseded slots are retired once their replacement is safe, and the LUKS header is backed up to `/var/lib/luksmith/header-backup/` (0700) before the first keyslot is touched.

> [!WARNING]
> **Honest ceiling:** TPM auto-unlock with an *unsigned* initramfs (any GRUB-based Ubuntu, luksmith or not) is weaker than BitLocker's signed-boot-chain binding. An attacker with disk access can tamper with the initramfs. This is Ubuntu's argument in LP #1980018 and it's fair. Mitigations: TPM+PIN (`systemd` mode on 24.04+ supports `--tpm2-with-pin`), or accept that the threat model is "lost/stolen laptop, powered off," which PCR-7-bound TPM unlock handles. The recovery key + escrow layers are unaffected either way.

---

## 🧪 Tests & CI

Every push exercises the full chain on a real LUKS2 volume, against **both** portal implementations:

format → enroll → escrow → admin reveal → RSA decrypt → **the recovered key actually opens the volume** (`cryptsetup open --test-passphrase`) → admin-triggered rotation → **the old key no longer opens it, the new one does**.

A separate job runs the **complete TPM lifecycle against a software TPM (swtpm)**: clevis enroll → verified TPM unlock → PCR 7 extended to simulate a firmware update → drift detected → automatic re-bind → verified TPM unlock again.

Plus unit tests on Python 3.10/3.12, the agent suite on a Fedora container, Go tests (RBAC + escrow, matching the Python server), the Intune discovery script against fixture data, shellcheck, the UI build, and a Docker image build with live health check.

### 🔬 Hardware acceptance test

> [!IMPORTANT]
> CI proves the escrow crypto and the software-TPM lifecycle, but the one thing it can't cover is a real TPM unlocking a real disk. **Before trusting luksmith on a fleet,** run the ~30-minute checklist in [HARDWARE-TEST.md](HARDWARE-TEST.md) on a spare TPM machine: enroll → **reboot with no passphrase prompt** → reveal + decrypt the escrowed key → confirm it opens the volume.

---

## 🔭 Roadmap

- [ ] `systemd-pcrlock` support once usable on shipped Ubuntu (≥25.10/26.04)

---

## 📄 License & support

Released under the [MIT License](LICENSE) © [Codemax IT Solutions Pvt Ltd](https://cdmx.in).

Questions or problems? [Open an issue](https://github.com/cdmx-in/luksmith/issues) or visit **[cdmx.in](https://cdmx.in)**.

<div align="center">

Developed and maintained by **Roney Dsilva** · [cdmx.in](https://cdmx.in)

</div>
