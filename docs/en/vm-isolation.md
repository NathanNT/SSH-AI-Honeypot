# VM isolation

The honeypot can run a few harmless commands in a real virtual machine, for exact answers. This is
optional and off by default.

> **Status.** The code was tested against simulated Proxmox and libvirt hosts, not against a real
> one. Run `ssh-ai-honeypot check-isolation` on yours before relying on it.

## Who decides

1. The parser says whether the line is one plain command: no pipe, redirection, variable or `sudo`.
2. A fixed policy compares its arguments with a list of 16 read-only programs (`lsblk`, `lspci`,
   `dpkg -l`, `systemctl status`...), each with its allowed options and operands. Everything else is
   denied.
3. Only then is the model told that it may ask. It answers with a marker that contains no command, so it
   cannot add or change one.
4. The policy judges again, checks the limits (session, address, hour), then runs the parsed arguments
   without a shell, as an unprivileged user, with limits on time, memory and output.

Every decision is recorded and shown in the dashboard. If anything fails, the visitor gets an ordinary
error; the command never runs elsewhere.

## The isolation model: no network card

The VM has **no network interface at all**. Commands go through the QEMU guest agent, over a virtual
serial channel. There is no firewall rule to get right, since there is nothing to filter.

At start, the program restores the snapshot and refuses to run unless all of these are proven:

- on the hypervisor, for the VM and its snapshot: no network card, no device passthrough, no shared
  folder, no custom QEMU arguments;
- in the VM: only the loopback interface, no IPv4 or IPv6 route, seven connection attempts to public and
  private addresses blocked, no name resolution.

A check that gives no answer counts as a failure. The quick part runs again before each visitor; if it
fails, the feature stays off until a restart.

## Preparing the VM

Do this on a hypervisor that holds nothing sensitive: a VM escape, though rare, would land there.

1. Create a small Debian 12 VM (1 vCPU, 1 GB, 8 GB). Give it a network card during installation only.
2. Install and configure it so that it matches the honeypot's identity: same host name, `nginx`,
   `mariadb-server`, `qemu-guest-agent`, `pciutils`. Create the user: `useradd -M -s /usr/sbin/nologin sandbox`.
3. Put no key, password or personal file in it. Shut it down.
4. **Remove the network card.** Enable the guest agent. Start the VM.
5. Take a snapshot named `clean`, with memory, so that restoring it takes seconds.

### Proxmox

Create a role limited to `VM.Audit`, `VM.PowerMgmt`, `VM.Snapshot.Rollback` and guest agent execution
(`VM.GuestAgent.Unrestricted` on Proxmox VE 9, `VM.Monitor` on version 8). Give it to a dedicated token on
this VM only, plus `Sys.Audit` on the node to follow tasks. Names of privileges change between versions:
check them in your host's documentation.

```bash
HONEY_SANDBOX_ENABLED=1
HONEY_SANDBOX_BACKEND=proxmox
HONEY_PROXMOX_URL=https://pve.example:8006
HONEY_PROXMOX_NODE=pve
HONEY_PROXMOX_VMID=9001
HONEY_PROXMOX_TOKEN_ID=honeypot@pve!sandbox
HONEY_PROXMOX_TOKEN_SECRET=...
HONEY_PROXMOX_CA_FILE=/etc/ssl/pve-root-ca.pem
```

The honeypot must reach the Proxmox API, which is sensitive: allow only that port, from that machine,
and never put the API on the public side.

### libvirt (isolated VPS)

The VPS must allow nested virtualisation. The user running the honeypot needs access to
`qemu:///system`, which amounts to root on that machine: keep it for a dedicated server.

```bash
HONEY_SANDBOX_ENABLED=1
HONEY_SANDBOX_BACKEND=libvirt
HONEY_LIBVIRT_DOMAIN=sandbox
```

### Which one

Proxmox is the better choice if you have a host to dedicate to it: the honeypot only holds a token
limited to one VM. In both cases, one VM serves one visitor at a time; the others get the model.

## Checking

```bash
ssh-ai-honeypot check-isolation
```

Every line must start with `ok`. Then add a network card to a copy of the VM and check that the command
fails: a control that never fails proves nothing.
