# Meltdown and Spectre: Reproducing the Attacks on a Cloud VM

**Author:** Harris Adnan · COSC 6385 Advanced Computer Architecture · December 2026
**Repository:** https://github.com/harris-ali1/Adnan_Harris_Spectre_Meltdown_HW

On an AWS EC2 instance running an Intel Xeon Platinum 8259CL (Cascade Lake), the **Spectre Variant 1**
proof of concept leaked a protected string from memory one byte at a time, while the **Meltdown** proof
of concept failed (0.03% success, which is noise), even with every OS mitigation turned off. That
matches the hardware: Cascade Lake fixes Meltdown in silicon, but Spectre comes from speculative
execution itself and is still exploitable.

---

## 1. How the attacks work

Modern CPUs run instructions ahead of time (out-of-order and speculative execution) and discard the
results if they should not have run. Registers and flags are rolled back correctly, but the **cache is
not**: anything the discarded instructions loaded stays cached. Both attacks turn that leftover cache
state into a way of reading memory the program should never see.

Both follow two steps:

1. **Make the CPU touch the secret transiently.** Get the processor to speculatively load a forbidden
   byte and use it as an index into an attacker-owned *probe array* (256 cache lines, one per byte value).
   The CPU then notices the mistake and throws the result away.
2. **Read the secret back through cache timing (Flush+Reload).** The probe array is flushed beforehand.
   Afterwards the attacker times a load from each of the 256 lines. The one line that loads fast was
   pulled in by the transient load, and its position is the secret byte.

### Meltdown (CVE-2017-5754, rogue data cache load)

On affected Intel CPUs, a user-mode load from a kernel address hands its data to dependent instructions
*before* the privilege check completes. The check eventually faults, but the kernel byte has already
indexed the probe array. The attacker suppresses the fault and recovers the byte. Any unprivileged
process can then read kernel memory, breaking user/kernel isolation.

### Spectre (CVE-2017-5753 / CVE-2017-5715)

Spectre targets the branch predictor. The attacker trains the predictor with valid inputs, then supplies
one that makes it guess wrong; during the misprediction window the wrong path reads and leaks data.

- **Variant 1, bounds check bypass (CVE-2017-5753).** An `if (x < array1_size)` check is predicted true
  for an out-of-range `x`, so `array1[x]` is read speculatively. *This is the variant reproduced here.*
- **Variant 2, branch target injection (CVE-2017-5715).** The indirect-branch predictor is poisoned so the
  victim speculatively jumps to an attacker-chosen gadget.

Spectre relies on branch prediction working exactly as designed, so there is no single flaw to patch.
That is why it still worked on this CPU while Meltdown did not.

---

## 2. Setup

| Item | Value |
|---|---|
| Platform | AWS EC2 `t3.micro`, us-east-2 (Ohio) |
| CPU | Intel Xeon Platinum 8259CL @ 2.50 GHz (Cascade Lake), family 0x6, model 0x55, stepping 0x7 |
| Microcode | 0x5003901 (latest available) |
| OS / kernel | Ubuntu Server 24.04 LTS (x86_64), Linux 7.0.0-1021-aws |
| Mitigations | Turned off at boot with `mitigations=off nopti` |
| Client | Windows 11, OpenSSH in PowerShell |

The proof-of-concept programs only read their own process's memory, so nothing outside the instance
was touched.

### Tools

- [`speed47/spectre-meltdown-checker`](https://github.com/speed47/spectre-meltdown-checker): reports which CVEs the machine is exposed to
- [`flxwu/spectre-attack-demo`](https://github.com/flxwu/spectre-attack-demo): Spectre Variant 1 proof of concept
- [`IAIK/meltdown`](https://github.com/IAIK/meltdown): Meltdown proof of concept from the paper's authors

### Procedure

1. Launch the EC2 instance and connect over SSH.
2. Install `build-essential` and `git`.
3. Disable CPU mitigations on the kernel command line and reboot.
4. Run `spectre-meltdown-checker`.
5. Build and run the Spectre proof of concept.
6. Build and run the Meltdown proof of concept.

### Problems and fixes

| # | Problem | Cause | Fix |
|---|---|---|---|
| 1 | Browser EC2 Instance Connect: "Failed to connect to your instance". | Security group allowed SSH only from my IP; Instance Connect comes from an AWS-owned range. | Connected from a local terminal with the key pair. |
| 2 | `chmod` not recognised. | PowerShell has no `chmod`. | Used Windows `icacls` instead. |
| 3 | `UNPROTECTED PRIVATE KEY FILE` / `Bad permissions ... BUILTIN`; key ignored. | The `.pem` was readable by the Windows `BUILTIN` group. | `icacls cpu_meltdown.pem /reset`, `/inheritance:r`, `/grant:r "<user>:R"`. |
| 4 | `mitigations=off` had no effect; `/proc/cmdline` unchanged after reboot. | Ubuntu cloud images load `/etc/default/grub.d/50-cloudimg-settings.cfg` after `/etc/default/grub`. | Added `/etc/default/grub.d/99-mitigations.cfg` appending the flags, ran `update-grub`, rebooted, checked `cat /proc/cmdline`. |
| 5 | `make: No targets specified and no makefile found` (Spectre demo). | The repo has no Makefile. | `gcc -std=c99 -O0 -o spectre spectre.c` (`-O0` keeps the speculative pattern intact). |
| 6 | Meltdown `reliability` never finished (3+ hours). | It loops forever by design. | Watched the rate settle near 0%, then `Ctrl+C`. |

---

## 3. Results

### 3.1 Vulnerability checker

Red `KO` = vulnerable, green `OK` = mitigated / not affected.

| CVE | Attack | Result |
|---|---|---|
| CVE-2017-5753 | Spectre v1 (bounds check bypass) | Vulnerable (KO) |
| CVE-2017-5715 | Spectre v2 (branch target injection) | Vulnerable (KO) |
| CVE-2018-3639 | Spectre v4 (speculative store bypass) | Vulnerable (KO) |
| CVE-2017-5754 | Meltdown (rogue data cache load) | Not vulnerable (OK): "CPU vendor reported model as not affected" |

The CPU reports the `RDCL_NO` bit, telling the OS it is immune to Meltdown in hardware.

![Checker summary](screenshots/checker-summary.png)

### 3.2 Spectre v1: leak succeeded

```bash
gcc -std=c99 -O0 -o spectre spectre.c
./spectre
```

The program read bytes outside the bounds-checked array one at a time through the cache side channel.
Nearly every byte scored 997–999 out of 1,000, far above the runner-up, and the recovered text was:

```
This is some sample sensitive data
```

![Spectre result](screenshots/spectre-result.png)

### 3.3 Meltdown: blocked by hardware

`./test` passed, but that only shows the covert channel works on memory the process is *allowed* to read.
The real test, `./reliability`, tries to read protected memory:

```
[/] Success rate: 0.03% (read 3223 values)
```

0.03% is noise. A vulnerable CPU scores close to 100% (the reference example report measured 99.79%).

![Meltdown reliability](screenshots/meltdown-reliability.png)

### 3.4 Summary

| Attack | Expected (no mitigations) | Observed | Verdict |
|---|---|---|---|
| Spectre v1 | Leaks a secret | Recovered `This is some sample sensitive data` | Works |
| Meltdown | Leaks kernel memory | 0.03% success (noise) | Blocked in hardware |

---

## 4. How the attacks are mitigated

### Software / OS

| Defence | Targets | How it works |
|---|---|---|
| KPTI / PTI | Meltdown | Unmaps almost all kernel memory from user-mode page tables; costs a page-table switch per syscall. |
| Retpoline | Spectre v2 | Compiler replaces indirect jumps with a "return trampoline" that traps speculation. |
| IBRS / IBPB / STIBP (microcode) | Spectre v2 | Restrict or flush branch-predictor state across privilege levels, processes and hyperthreads. |
| SSBD | Spectre v4 | Stops loads from speculatively bypassing earlier stores. |
| `lfence` / index masking | Spectre v1 | Serialising barrier or masked index after sensitive bounds checks. |
| Site isolation, coarse timers | Spectre in browsers | Per-site processes and degraded timers so pages can't time cache hits. |

Leaving the kernel's default mitigations on enables the right set automatically; this experiment had to
turn them **off** just to see Spectre work.

### Hardware

- **Meltdown fixed in silicon** from Cascade Lake on (`RDCL_NO`), which is why the PoC failed here.
- **Enhanced IBRS (eIBRS):** always-on hardware branch isolation against Spectre v2, cheaper than retpoline.
- **Newer microarchitectures** keep closing variants (L1TF, MDS, ...) in hardware.

**Takeaway:** Meltdown is solved on modern Intel hardware. Spectre is inherent to speculation and still
needs layered compiler, kernel, microcode and application defences, each with some performance cost.

---

## References

1. speed47, *spectre-meltdown-checker*. https://github.com/speed47/spectre-meltdown-checker
2. IAIK, *Meltdown proof of concept*. https://github.com/IAIK/meltdown
3. flxwu, *spectre-attack-demo*. https://github.com/flxwu/spectre-attack-demo
4. M. Lipp et al., *Meltdown: Reading Kernel Memory from User Space*, USENIX Security 2018.
5. P. Kocher et al., *Spectre Attacks: Exploiting Speculative Execution*, IEEE S&P 2019.