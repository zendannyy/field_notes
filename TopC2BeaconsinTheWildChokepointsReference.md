# Top C2 Beacons in the Wild: Chokepoints Reference

Nov 26, 2026

  
Beacon periodicity, outbound HTTPS/DNS behavior, and URI/payload entropy are the durable cross-framework chokepoints; they persist even when operators customize profiles, whereas per-framework signatures (JA3, byte-size ranges) are tunable and best used as contributing signals. Ranking below reflects malicious-use prevalence from 2025 & 2026 (Kaspersky/Securelist) and infrastructure telemetry.



## Top C2 beacons and their network indicators

Sliver, Havoc, Metasploit, Mythic, COLDCAT, and Cobalt Strike were the most frequently used C2 frameworks in malicious attacks from Q2 2025 through Q3 2026 per Kaspersky data; Cobalt Strike remains Red Canary's most-observed framework in customer environments. Indicators below are network-observable (what you'd write detections against), not endpoint artifacts.

  

![C2 Frameworks 2026](./images/C2Frameworks2026.png)
[Source](https://securelist.com/vulnerabilities-and-exploits-in-q3-2026/122124/)

  
  
| # | Framework (implant) | Key network-observable indicators | Reference source | Per-framework commonalities |
| --- | --- | --- | --- | --- |
| 1 | Cobalt Strike (Beacon) | Default HTTPS/443; malleable C2 profiles mimicking jQuery/OneDrive/Amazon; HTTP header/URI length 171–256 bytes with base64/netbios encoding; default JA3 a0e9f5d64349fb13191bc781f81f42e1 & 72a589da586844d7f0818ce684948eea, JARM 07d14d16...; team-server TCP 50050; some DNS servers return 0.0.0.0 when busy; DNS beacon uses A-record subdomain queries; ±30% jitter | [Vectra](https://www.vectra.ai/topics/cobalt-strike); [DFIR Report](https://thedfirreport.com/2022/01/24/cobalt-strike-a-defenders-guide-part-2/); [Hive Security](https://hivesecurity.gitlab.io/blog/cobalt-strike-detection-hunting/); [US Patent 12107826](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/12107826) | Outbound HTTPS/443; malleable profiles; TLS-fingerprintable; periodic beacon + jitter |
| 2 | Sliver (Go implant) | Supports HTTP, WireGuard, and DNS for C2; random-static-asset URIs (e.g. /abcdefghij.woff); high-entropy URIs, stager patterns; extra randomization layered into beacon traffic; default HTTP triggers a Suricata app-layer protocol mismatch (both directions); larger payloads that tools pick up more easily | [Red Canary](https://redcanary.com/threat-detection-report/trends/c2-frameworks/); [Vectra](https://www.vectra.ai/blog/detecting-sliver-c2-when-advanced-beaconing-tries-to-hide-in-plain-sight); [cyber.wtf](https://cyber.wtf/2024/12/06/detection-of-c2-using-suricata/); [Corelight](https://corelight.com/blog/new-sliver-c2-detection-released-redteam-detected) | Multi-protocol incl. DNS; high-entropy URIs; Go-based; encrypted channel |
| 3 | Metasploit (Meterpreter) | Default staging ports 4444, 8080, 8443; reverse TCP/HTTP(S) stagers; predictable two-phase stager → stage fetch; direct-IP callbacks common | [Securelist](https://securelist.com/vulnerabilities-and-exploits-in-q2-2025/117333/); [dnsguard](https://github.com/mchandru-root/dnsguard); [Red Canary](https://redcanary.com/threat-detection-report/trends/c2-frameworks/) | Non-standard ports; staged payload fetch; direct-IP callback |
| 4 | Havoc (Demon) | Default HTTP C2 less sophisticated than Sliver; "ET MALWARE Havoc Framework Header in HTTP Response" signature fires; traffic blends into POST/200 transaction pairs; AES-256-CTR with random 256-bit keys; sleep obfuscation, indirect syscalls, ETW patching; observed tunneling C2 through SharePoint files via Microsoft Graph API | [cyber.wtf](https://cyber.wtf/2024/12/06/detection-of-c2-using-suricata/); [SecurityScientist](https://www.securityscientist.net/blog/12-questions-and-answers-about-havoc-c2-framework/); [arXiv 2507.00189](https://arxiv.org/pdf/2507.00189); [alphahunt](https://blog.alphahunt.io/modular-c2-frameworks-quietly-redefine-threat-operations-for-2025-2026/) | POST/200 pairs over HTTPS; AES-encrypted; abuses trusted SaaS (Graph/SharePoint) |
| 5 | Brute Ratel C4 (Badger) | Badger User-Agent and URI patterns; traffic deliberately shaped to blend into legitimate web activity; Badger among the hardest-to-detect implants; licensing/watermarks limit spread; purpose-built for EDR evasion | [dnsguard](https://github.com/mchandru-root/dnsguard); [Vectra](https://www.vectra.ai/blog/detecting-sliver-c2-when-advanced-beaconing-tries-to-hide-in-plain-sight); [InfoSecStuff](https://infosecstuff.com/c2-frameworks-that-dominate-the-underground/) | HTTPS blend-in; low network footprint; TLS/UA-fingerprintable |
| 6 | Mythic (multi-agent) | API endpoint and callback URI patterns; rated high-detectability on URI patterns; modular per-agent profiles (HTTP, DNS, WebSocket) so indicators vary by agent; flagged as a priority detection target for 2025–2026 | [dnsguard](https://github.com/mchandru-root/dnsguard); [alphahunt](https://blog.alphahunt.io/modular-c2-frameworks-quietly-redefine-threat-operations-for-2025-2026/); [InfoSecStuff](https://infosecstuff.com/c2-frameworks-that-dominate-the-underground/) | Callback URIs; modular profiles; cloud-integrated |

  
## Cross-framework commonalities (the chokepoints)

These behaviors are shared across most or all frameworks above, the highest-leverage detection surfaces, which is what a chokepoints approach targets.

- **Periodic beaconing with jitter.** Cobalt Strike, Sliver, Havoc, and Mythic all default to HTTPS/443, use legitimate-looking User-Agents, and support domain fronting through CDNs such as Cloudflare or Amazon CloudFront. CISA guidance notes beacons appear as highly regular intervals even with jitter, detectable via statistical analysis of connection frequency; RITA scores statistical periodicity across hundreds of connections even when jitter is applied. This seems like the strongest cross-cutting chokepoint not dependendent on any single framework's signature.

- **Outbound HTTPS/443 blending with web traffic.** Nearly all default here; on the wire a Cobalt Strike beacon looks identical to a browser fetching a page. Malleable/custom profiles reshape URIs, headers, and User-Agents to imitate jQuery, OneDrive, or Amazon.

- **TLS handshake fingerprintability (JA3/JA3S/JA4/JARM).** Works across frameworks because it describes the handshake, not the encrypted content, should be treated as enrichment: a JA3 value may be shared by a legitimate library, and operators can change TLS config to alter the JARM hash, so absence of a match doesn't rule a framework out. 
(MITRE ATT&CK Detection Strategies)


- **Payload/URI entropy.** High-entropy URI analysis (>60% unique characters), non-browser User-Agent detection (python-requests, curl, wget, PowerShell), and payload entropy analysis for encrypted/packed data generalize across Sliver, Havoc, Brute Ratel, and Mythic

- **Process/network correlation.** cmd.exe, regsvr32.exe, and LOLBins making regular HTTPS connections are high-confidence C2 indicators, the endpoint-to-network join is framework-agnostic.

- **Outbound DNS as a channel.** Directly present in Sliver and Cobalt Strike (DNS beacon); Cobalt Strike DNS C2 heuristics key on TXT-record queries (dns.qry.type==16) and A-record subdomain queries to the team-server domain. DNS is a chokepoint because it's frequently under-monitored and impossible to block wholesale. AI-assisted detection seems like the way here.


- **Abuse of trusted cloud SaaS as C2 transport (2025–2026 trend).** Defenders now monitor for abuse of cloud APIs (Microsoft Graph, SharePoint); the HazyBeacon backdoor used AWS Lambda URLs over HTTPS to piggyback on trusted serverless infrastructure and avoid simple IP/domain blocking. also has used trusted communications channels (Discord, Slack, Telegram) to route its traffic, evading traditional C2 based detection. This erodes the domain/IP-reputation chokepoint and pushes detection toward behavior.

  

## Caveat: payload size is the weakest signal

Hard byte-size signatures are the least durable commonality. Cobalt Strike's 171–256 byte URI range is well-documented, and Sliver/Havoc payloads are relatively larger. But these are tunable per-profile and per-build, so they belong in a multi-factor rule as a contributing signal, not as standalone detections. The durable chokepoints are beacon periodicity, outbound HTTPS/DNS behavior, and entropy, since those persist even when operators customize.



  
## Sources
  
- [alphahunt: Modular C2 Frameworks Redefine Threat Operations 2025–2026](https://blog.alphahunt.io/modular-c2-frameworks-quietly-redefine-threat-operations-for-2025-2026/)
- [arXiv 2507.00189: Inside a Ready-to-Go Havoc C2 Infrastructure](https://arxiv.org/pdf/2507.00189)
- [Bitdefender APT36: A Nightmare of Vibeware](https://www.bitdefender.com/en-us/blog/businessinsights/apt36-nightmare-vibeware)
- [C2-Profiler (GitHub): beacon/URI/JA3 fingerprints](https://github.com/mazen91111/C2-Profiler)
- [Corelight: New Sliver C2 Detection Released](https://corelight.com/blog/new-sliver-c2-detection-released-redteam-detected)
- [cyber.wtf: Detection of C2 Traffic Using Suricata (Sliver, Havoc)](https://cyber.wtf/2024/12/06/detection-of-c2-using-suricata/)
- [Decryption Digest: Detect C2 Beaconing: Network Log Analysis (CISA guidance, defaults)](https://www.decryptiondigest.com/blog/how-to-detect-c2-beaconing-traffic-network-logs)
- [dnsguard (GitHub): per-framework URI/User-Agent indicators](https://github.com/mchandru-root/dnsguard)
- [Google Cloud Threat Intelligence: SolarWinds Supply Chain to Compromise Multiple Global Victims With SUNBURST Backdoor](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor)
- [Hive Security: Cobalt Strike Detection & Hunting](https://hivesecurity.gitlab.io/blog/cobalt-strike-detection-hunting/)
- [InfoSecStuff: C2 Frameworks That Dominate the Underground](https://infosecstuff.com/c2-frameworks-that-dominate-the-underground/)
- [Kaspersky / Securelist: Vulnerabilities and exploits in Q3 2026 (C2 framework prevalence)](https://securelist.com/vulnerabilities-and-exploits-in-q3-2026/122124/)
- [MITRE ATT&CK: T1001.003 Detection Strategies](https://attack.mitre.org/detectionstrategies/DET0470/)
- [MITRE ATT&CK: T1071.001 Detection Strategies](https://attack.mitre.org/detectionstrategies/DET0027/)
- [Recorded Future: 2025 Year in Review: Malicious Infrastructure](https://www.recordedfuture.com/research/2025-year-in-review-malicious-infrastructure)
- [Red Canary: Threat Detection Report: C2 Frameworks](https://redcanary.com/threat-detection-report/trends/c2-frameworks/)
- [SecurityScientist: 12 Questions and Answers About Havoc](https://www.securityscientist.net/blog/12-questions-and-answers-about-havoc-c2-framework/)
- [Splunk: Modern C2 Attacks: Detect & Defend (HazyBeacon, cloud C2)](https://www.splunk.com/en_us/blog/learn/c2-command-and-control.html)
- [The DFIR Report: Cobalt Strike, a Defender's Guide Part 2 (JA3/JARM)](https://thedfirreport.com/2022/01/24/cobalt-strike-a-defenders-guide-part-2/)
- [US Patent 12107826: Cobalt Strike Beacon HTTP C2 heuristic detection (URI byte range)](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/12107826)
- [Vectra: Cobalt Strike: Complete detection and defense guide for security teams](https://www.vectra.ai/topics/cobalt-strike)
- [Vectra: Detecting Sliver C2](https://www.vectra.ai/blog/detecting-sliver-c2-when-advanced-beaconing-tries-to-hide-in-plain-sight)
