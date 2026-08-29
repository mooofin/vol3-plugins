# macOS Volatility 3 Plugins

Needs an **ISF** matching the image's Darwin build.

## macOS plugins

### `mac_hostname`: system hostname

### `mac_loginwindow_creds`: plaintext login credentials

both tested on https://github.com/Azr43lKn1ght/DFIR-LABS/tree/main/S4nct1m0ny

---

## Windows plugins

### herpaderping

Two forms: the PoC's `herpaderp process` mode (temporary `%TEMP%\THxxxx.tmp` backer plus a PEB path rewritten to a benign executable), and classic Process Herpaderping, where the path is unchanged but `EPROCESS.ImageFilePointer` is null because the process came from a supplied section (can be improved)

### doppelganging

Process Doppelganging (TxF rollback) and the other section-based variants leave an image section with a null/delete-pending `FILE_OBJECT`

### ghosting

Process Ghosting and the `ghost`/`ghost hollow` PoC modes mark the payload file for deletion before mapping it. The plugin checks `ImageFilePointer.DeletePending` and VAD DeleteOnClose, matching Volatility's built-in `windows.processghosting`.

### herpaderply_hollowing

The `herpaderp/ghost/locker hollow` modes map a second image into a suspended process and rewrite `PEB.ImageBaseAddress` while the kernel keeps `SectionBaseAddress`.

### Blogs about the techniques

- Techniques and PoCs: [Process Herpaderping](https://jxy-s.github.io/herpaderping/) and its [technical deep dive](https://jxy-s.github.io/herpaderping/res/DivingDeeper.html), [Process Ghosting (Elastic)](https://www.elastic.co/blog/process-ghosting-a-new-executable-image-tampering-attack), [Process Doppelgänging (MITRE T1055.013)](https://attack.mitre.org/techniques/T1055/013/), [Process Hollowing (MITRE T1055.012)](https://attack.mitre.org/techniques/T1055/012/), [Hagrid29 PoC](https://github.com/Hagrid29/herpaderply_hollowing), [transacted hollowing](https://github.com/hasherezade/transacted_hollowing).
- Detection research: [Microsoft on legacy process creation](https://www.microsoft.com/en-us/security/blog/2022/06/30/using-process-creation-properties-to-catch-evasion-techniques/), [Bitdefender on process impersonation](https://techzone.bitdefender.com/en/tech-explainers/what-is-process-impersonation.html), [CrowdStrike on herpaderping](https://www.crowdstrike.com/en-us/blog/herpaderping-security-risk-or-unintended-behavior/), [imgmalfind paper (DFRWS 2023)](https://dfrws.org/wp-content/uploads/2023/07/block-windowsmemoryforensics.pdf), [Reconstructing Executables Part 1](https://www.huntandhackett.com/blog/reconstructing-executables-part1).
- Volatility implementations: [hollowprocesses](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/windows/malware/hollowprocesses.html), [processghosting](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/windows/malware/processghosting.html), [suspicious_threads](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/windows/malware/suspicious_threads.html).

---

## Building ISF for macOS memory dumps

Build the ISF with [`dwarf2json`](https://github.com/volatilityfoundation/dwarf2json) and drop it in `volatility3/symbols/mac/`. Re-encode and run `vol --clear-cache`.

Read [mooofin.github.io/portfolio/blog/s4nct1m0ny.html](https://mooofin.github.io/portfolio/blog/s4nct1m0ny.html) for how to build.

## Working on

- mac_jit_spray_detect
- mac_dyld_maps
- mac_machocarve

## TODO

- Rosetta 2 AOT translation caches [rewterz.com/threat-advisory/hackers-exploiting-x86-64-binaries-on-apple-silicon-to-distribute-macos-malware](https://rewterz.com/threat-advisory/hackers-exploiting-x86-64-binaries-on-apple-silicon-to-distribute-macos-malware)
- ObjC swizzling detection [ret0.dev/posts/macos-amfi-bypass-objc-runtime-swizzle/](https://ret0.dev/posts/macos-amfi-bypass-objc-runtime-swizzle/)
- libdispatch (GCD) queues [macinternals.app/en/blog/libdispatch-internals](https://www.macinternals.app/en/blog/libdispatch-internals)

## NOTES

[app.notion.com/p/mac-volatility-plugins-3a2d4af5a795813d9a3ed1aff6a67087](https://app.notion.com/p/mac-volatility-plugins-3a2d4af5a795813d9a3ed1aff6a67087)
