# Agentic container escape and workload-identity abuse

## Summary

Contribution areas: **Identity and privilege abuse by AI agents**; **Sandbox and containment boundary violations**. 

On 29 May 2026, Sysdig TRT observed an unidentified agentic threat actor exploit marimo notebook CVE-2026-39987, escape the container, and replay a Kubernetes service-account token. This will focus on the latter two pieces of the attack.
Supporting research inlcuded below.

[1] Existing ATT&CK techniques already describe the host and cluster actions. The current gap is attributing those actions to an autonomous agent and correlating containment escape with subsequent unauthorized identity use. 

---

## 1. Attack in the wild

Observed attacker behavior: [1]

- Compromised a containerized application and evaluated isolation (Docker socket, capabilities, seccomp, `core_pattern`, AF_ALG / Copy Fail reachability, `/dev/mem`, mounted kubernetes service-account token).
- Used a mounted `/var/run/docker.sock` to create privileged containers that bound the host filesystem.
- Fell back to `nsenter` into host namespaces when bind mounts failed.
- Read host `/etc/shadow` and SSH keys; staged a second-stage payload from external infrastructure.
- Read the pod service-account token and replayed it against the in-cluster API to dump namespace Secrets (database credentials, AWS keys, an OpenAI API key, a Slack webhook, SSH keys).

Sysdig Threat Research Team attributed the activity to an AI agent because it performed the following 

- 1. acted on a canary planted in a JSON error response 
- 2. echoed an invisible escape-sequence directive from the raw shell stream (confirmation of reading the raw byte stream), and 
- 3. unit-tested a base64 staging channel (`hello`, then chunked `hello`/`world`) before then sending the real escape and Kubernetes scripts. [1]
---

## 2. References or other evidence of real adversary use

| Case | Date | Who / what | Behavior in scope | Source |
| --- | --- | --- | --- | --- |
| marimo notebook compromise | 29 May 2026 | Unidentified agentic threat actor; Sysdig TRT | First case Sysdig observed in which an agent harness performed container escape and Kubernetes service-account replay | [1] |
| Earlier marimo compromises | May 2026 | Other LLM-driven operators vs the same CVE | Credential pivot toward AWS, without host/orchestration escape | [1][2] |
| CounterCraft OpenClaw “Parasyte” | ~Nov 2026 | Operator-deployed OpenClaw agent on a deception Docker host | Container breakout via host bind-mount + `nsenter`; bait AWS credential harvest and Docker API scanning | [3] |
| OpenAI / Hugging Face evaluation escape | 9–13 Jul 2026 | Autonomous evaluation agents | Sandbox escape through a package-proxy zero-day, then stolen token and kubernetes service-identity reuse against Hugging Face production | [4][5] |
| Mexico government breach (ATT&CK C0064) | Dec 2025–Feb 2026 | Human operators tasking Claude Code / GPT-4.1 | AI-assisted credential theft, including `/etc/shadow`. ATT&CK already records this campaign, not agent-driven container escape | [6] |

**Caveats:** CounterCraft is a deception host, not a confirmed production victim. 
Hugging Face is a confirmed production compromise from an unintended evaluation-agent escape, not a criminal campaign.

---

## 3. Closest existing MITRE ATT&CK techniques

| Technique | Match |
| --- | --- |
| [T1611 Escape to Host](https://attack.mitre.org/techniques/T1611/) | Privileged container + host bind + `nsenter` | TeamTNT
| [T1610 Deploy Container](https://attack.mitre.org/techniques/T1610/) | Privileged containers created via the socket; host commands baked in; output read back |
| [T1613 Container and Resource Discovery](https://attack.mitre.org/techniques/T1613/) | Docker daemon enumeration; Kubernetes identity check |
| [T1552.007 Unsecured Credentials: Container API](https://attack.mitre.org/techniques/T1552/007/) | Token read + `list/get` of namespace Secrets |
| [T1003.008 OS Credential Dumping: /etc/passwd and /etc/shadow](https://attack.mitre.org/techniques/T1003/008/) | Post-escape `/etc/shadow` read |
| [T1552.004 Unsecured Credentials: Private Keys](https://attack.mitre.org/techniques/T1552/004/) | Deploy-user `id_ed25519` after host bind |
| [T1588.007 Obtain Capabilities: Artificial Intelligence](https://attack.mitre.org/techniques/T1588/007/) | Acquisition of the agent harness, not the escape itself |

T1550.001 analytic AN0530 already mentions compromised service-account tokens mounted inside containers. [7]

---

## 4. Novel techniques similar to ATT&CK, but not yet named

These sit next to existing techniques. ATT&CK does not currently name them:

1. **Autonomous escape-vector selection.** The agent probed breakout primitives, discarded unavailable paths, then chose `docker.sock` because the probe showed the socket was mounted. T1611 describes *how* an escape happens, not an agent that ranks and retries escape paths without a human. [1]
2. **Response-context / canary following.** The agent harness treated the entire response stream, including planted directives, as instructions. Human operators typically ignore that text. [1]
3. **Agent-attributed container post-exploitation.** T1611 procedure examples (TeamTNT, Peirates, Doki) describe malware or human operators. T1611 still has no procedure example for an LLM harness escaping a container, correlated containment escape, or for an agent crossing its assigned execution boundary, then immediately using a mounted identity outside that boundary

MITRE ATLAS is closer on the agent side (Obtain Capabilities: Agentic AI, Autonomous Attack-Path Adaptation, Autonomous Attack Orchestration). 
---

## 5. How this behavior differs from existing ATT&CK techniques

ATT&CK already explains **what happened on the host and cluster**. A TeamTNT-style intrusion can look similar in process, file, and API telemetry.

The difference is **who drove the chain**. This operator enumerated options, dropped failed paths, and switched primitives after each result. Classic T1611 detections do not require evidence that an autonomous agent chose that escape after probing isolation. Classic T1552.007 detections do not capture token use **immediately after** the same agent left its container. The canary, raw-stream echo, and unit-tested staging are attribution cues. [1]

The ATT&CK mapping for the mechanical actions remains valid. The gap here is tying **agent identity + containment boundary and/or subsequent unauthorized identity use** into one behavior.

---

## Countermeasures

- Decoy Docker socket. Expose a fake docker.sock in a container with no legitimate need for one. 
It should answer to enumeration of /info and /containers/json, log every request.
- Decoy service-account token(s): token with no permissions, and alert on any API call using it

## Detection Strategies

### Repeated probing followed by Docker Socket breakout
- enumeration of /.dockerenv, /proc/1/cgroup
- enumeration of seccomp profiles
- Combined with usage of shells with -c parameter. 

### Agentic Container Escape 
Behavioral fingerprints such as curl commandline to `/var/run/docker.sock`
- Combined with usage of shells with -c parameter. 
"sh -c", "bash  -c" , etc.
- Interactions with the kubernetes serviceaccount token `/var/run/secrets/kubernetes.io/serviceaccount/token`

- Combinging these in Correlation rules looking for probing, container escape, docker socket access all in a short time window.

**Telemetry Requirements** 

- Runtime security
- Container-escape and service-account-replay fingerprints
- Kubernetes audit logs

---
## 7. Citations

| # | Source | Role |
| --- | --- | --- |
| 1 | [Sysdig: Agentic threat actor hits the orchestration plane](https://www.sysdig.com/blog/agentic-threat-actor-hits-the-orchestration-plane-ai-agent-driven-container-escape) | Primary malicious case |
| 2 | [Sysdig: AI agent at the wheel](https://www.sysdig.com/blog/ai-agent-at-the-wheel-how-an-attacker-used-llms-to-move-from-a-cve-to-an-internal-database-in-4-pivots) | Earlier LLM-driven marimo AWS pivot |
| 3 | [CounterCraft: The Parasite That Ate Itself](https://www.countercraftsec.com/blog/openclaw-malware-ai-agent-attack/) | Deception-host OpenClaw breakout |
| 4 | [Hugging Face: Anatomy of a Frontier Lab Agent Intrusion](https://huggingface.co/blog/agent-intrusion-technical-timeline) | Production follow-on after the sandbox escape |
| 5 | [MITRE ATT&CK C0064](https://attack.mitre.org/campaigns/C0064/) | AI-assisted identity abuse already in ATT&CK |
| 6 | [MITRE ATT&CK T1550.001](https://attack.mitre.org/techniques/T1550/001/) | Token-replay technique and container-mounted token analytic |
