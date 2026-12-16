# Labeling guide

This guide is used twice: **people read it** before they label, and **`label.py` sends it word for word to the LLM**.
Both therefore follow the same rules. If you change a rule, re-run the LLM labelling (see the README).

## General rules

- Read **only the CVE description**. Do not look up the commit, the CVSS score or the CWE: the LLM does not see them
  either, and the CWE is sometimes wrong.
- Give exactly one value for each of the three fields.
- Do not guess. If the description does not tell you, choose `unclear` (or `other` for `bug_type`).
- Many descriptions are kernel commit messages with a crash report (KASAN, KMSAN, UBSAN, syzbot). The first line of
  such a report usually names the bug, e.g. `BUG: KASAN: slab-use-after-free in ...`.

## Field 1: `bug_type`: what goes wrong in the code

Label the failure the description shows, not every step that leads to it. If several values fit, take the **first one
in this list** that the description supports. Example: a race that ends in a use-after-free is `use-after-free`.

| value | use it when |
|---|---|
| `use-after-free` | memory is used after it was freed: use-after-free, double free, dangling pointer, reference count dropping to zero too early |
| `out-of-bounds` | a read or write goes past the end (or before the start) of a buffer or array: buffer overflow, out-of-bounds index, `slab-out-of-bounds` |
| `null-pointer` | a NULL pointer is dereferenced |
| `uninitialized-memory` | memory or a variable is used before it was set, including uninitialized bytes copied to user space (`KMSAN: uninit-value`, `kernel-infoleak`) |
| `memory-leak` | memory or another resource is never freed |
| `race` | a data race, missing or wrong locking, or a deadlock |
| `integer-overflow` | an integer overflows, underflows, has the wrong sign or is shifted too far (`UBSAN: shift-out-of-bounds`), and no memory error from above is described |
| `missing-check` | a permission, capability or input-validation check is missing or wrong, and no memory error from above is described |
| `speculation` | a CPU speculative-execution issue (Spectre, Meltdown, retbleed and similar) |
| `other` | anything else: infinite loop, wrong `WARN_ON`/`BUG_ON`, logic error, wrong return value, or the description does not say |

## Field 2: `attacker`: who can trigger the bug

Choose the **least privileged** attacker that the description supports, on a normal Linux system.

| value | use it when |
|---|---|
| `remote` | someone over a network or radio link, without an account on the machine: crafted packets, a malicious server or peer, Wi-Fi, Bluetooth |
| `local-unprivileged` | an ordinary local user or program, with no special rights. **Convention:** bugs that need `CAP_NET_ADMIN` or another capability an ordinary user can get inside a user namespace also count here, but only for things that user can create inside it: netfilter / nftables, traffic control, routing, virtual network interfaces (veth, bridge, tun), and the filesystems listed in rule 2 |
| `local-privileged` | someone who is already root or has a real capability (one in the initial namespace): loading modules, writing root-only files in `/sys` or `/proc`, mounting a crafted filesystem image, configuring real hardware |
| `physical-device` | a malicious or broken piece of hardware: a USB device, a crafted device descriptor, malicious firmware, a device plugged in |
| `unclear` | the description does not say how the bug is reached, e.g. an error path in driver probe/remove, a failed memory allocation, or a hardware fault |

**`unclear` is the right answer more often than you think.** Most kernel commit messages describe the bug, not the
attacker. Use these rules, in order:

1. Choose a value other than `unclear` **only if the description names how the bug is reached**: a system call, an
   ioctl, a socket, a file in `/sys` or `/proc`, a mount, a network packet, a device, a command (`tc`, `rmmod`,
   `cat ...`). Do **not** infer the attacker from the subsystem name alone ("it is a network driver, so it must be
   remote" is a guess).
2. These always need root, so they are `local-privileged`: removing or loading a module (`rmmod`, driver unload),
   debugfs, kexec, ftrace/kprobes, writing to `sysfs` driver files, and mounting a filesystem stored on a disk or an
   image (ext4, xfs, btrfs, ntfs, hfs and other block filesystems). Configuring a real network card or wireless
   device (`ethtool`, `iw`, Wi-Fi or Bluetooth management, device reset) is also `local-privileged`: the device
   belongs to the initial namespace, so the user-namespace convention does not apply. The same holds for generic
   netlink commands marked `GENL_ADMIN_PERM`.
   The exception: filesystems an ordinary user can mount inside a user namespace (tmpfs, overlayfs, FUSE, proc,
   sysfs, cgroup, mqueue) are `local-unprivileged`.
3. A bug reached only through a failed allocation, a probe or remove error path, a firmware or hardware fault, a
   hypervisor or an untrusted host is `unclear`.
4. A crafted filesystem image is `local-privileged`, unless the description says it can come in on a USB stick or
   by auto-mount: then it is `physical-device`. If it says an unprivileged user can trigger the bug on an image
   that is already mounted, it is `local-unprivileged`.

## Field 3: `impact`: the worst result an attacker can plausibly get

Base this on what the description says, not on what might be possible with a perfect exploit.

| value | use it when |
|---|---|
| `privilege-escalation` | the description says an attacker can gain privileges, become root, run code or escape a container |
| `memory-corruption` | kernel memory can be overwritten or used after free: out-of-bounds write, use-after-free, double free, heap corruption |
| `information-leak` | kernel memory or secrets can be read: out-of-bounds read, uninitialized memory copied to user space, pointer leak |
| `denial-of-service` | the result is a crash, panic, hang, deadlock, NULL dereference, `WARN`, or resources running out (e.g. a memory leak) |
| `none` | the fix has no visible security effect (a wrong warning message, a cosmetic or performance fix) |
| `unclear` | the description does not let you tell |

Rules for the common hard cases:

1. **Label the memory error, not only the symptom.** A use-after-free, double free or out-of-bounds write is
   `memory-corruption`, even when the description only reports a crash.
2. An out-of-bounds read is `information-leak` only if the data read can reach the attacker: copied to user space,
   sent in a packet, shown in a file or log. An over-read that stays inside the kernel (for example a KASAN
   `slab-out-of-bounds` read reported as a crash) is `denial-of-service`. If the description says it is harmless,
   use `none`.
3. A memory leak, `WARN`, `BUG`, hang, deadlock, stall or infinite loop is `denial-of-service`, **not** `none`.
4. Use `none` only when the description says the effect is harmless, or the fix is cosmetic, a build fix, a
   statistics or log-message fix, or code that only runs in tests (KUnit, unittests). A fix that removes a `WARN`
   because the warning itself was wrong is also `none`.
5. A **latent** bug, which the description says cannot be triggered today ("no caller does this yet", "theoretical",
   "in preparation for", hardening found by code review with no way to reach it), still gets its `bug_type`, but
   `impact: none` and `attacker: unclear`. "Potential" or "possible" alone does not make a bug latent.
6. Getting around a security restriction (a permission, an ACL, a lock bit) without gaining privileges has no value
   of its own: choose `unclear`.

## Three worked examples

**CVE-2024-53104**: *"media: uvcvideo: Skip parsing frames of type UVC_VS_UNDEFINED in uvc_parse_format. This can lead
to out of bounds writes since frames of this type were not taken into account when calculating the size of the
frames buffer."*
→ `bug_type: out-of-bounds` (the text names out-of-bounds writes), `attacker: physical-device` (a USB camera sends the
frame descriptors), `impact: memory-corruption` (an out-of-bounds write; the text does not mention privileges).

**CVE-2023-52433**: *"netfilter: nft_set_rbtree: skip sync GC for new elements in this transaction. ... otherwise
commit path might walk over an already released object."*
→ `bug_type: use-after-free` (walking an already released object), `attacker: local-unprivileged` (nftables, see the
convention above), `impact: memory-corruption`.

**CVE-2019-13272**: *"ptrace_link in kernel/ptrace.c mishandles the recording of the credentials of a process ...
which allows local users to obtain root access ..."*
→ `bug_type: missing-check` (credentials are not checked correctly), `attacker: local-unprivileged`,
`impact: privilege-escalation` (the text says root access).
