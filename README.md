# TACACS+ and RADIUS Hardening: who can run "configure terminal" is the real perimeter

Device administration authentication is the most under-audited control plane in enterprise networks, and my thesis after years of assessing Cisco-heavy estates is this: TACACS+ and RADIUS are deployed as an afterthought to the devices they serve, so the entire security model of "who can configure the network" rests on the least-reviewed protocol in the estate. Whoever controls authentication to the devices controls the network, full stop.

## The impersonation span: a mental model

The model that organizes AAA hardening I call the impersonation span: for any device administration path, the span is the window and breadth of access an attacker gets by impersonating the AAA layer. The span has three components, each mapping to a finding family. Secret compromise: whoever holds the TACACS+ shared secret can stand up a rogue daemon (or rogue client) and impersonate the authentication layer to every device using that secret -- the span is the whole fleet on that secret. Fallback inheritance: whoever can make the AAA daemon unreachable inherits whatever the fallback grants -- the span is whatever `local` or `none` allows, per device. Authorization void: wherever commands are not authorized per-command, the span is privilege 15 for anyone with any admin credential.

## The shared secret is the whole security model

TACACS+ encrypts the packet body -- usernames, commands, and responses -- with an obfuscation key derived from the shared secret (pseudo-pad, per RFC 8907), and RADIUS obfuscates only the User-Password attribute using an MD5-based scheme (RFC 2865) while everything else crosses in cleartext. In both cases the shared secret is doing nearly all the cryptographic work, and in both cases the secret is commonly weak, reused across dozens of devices, or pasted in a change-ticket from 2016. The assessment action is direct: enumerate shared secrets per device, test their strength, check for reuse across sites and across TACACS and RADIUS roles, and treat a secret reused between a lab switch and an internet-facing VPN concentrator as what it is -- a credential leak:

```
! the line that quietly holds the network together, on ten thousand devices
tacacs server AAA-PRIMARY
 address ipv4 10.0.99.10
 key 7 08334D40081C0B0A0A00 ! type-7 -- reversible obfuscation, not encryption
!
radius server LEGACY-EAP
 address ipv4 10.0.99.20 auth-port 1812 acct-port 1813
 key same-secret-everywhere
```

A weak AAA secret is not a hardening gap, it is a network-wide credential with a long shelf life, since these secrets rotate roughly never.

## TACACS+ command authorization is where trust is actually enforced

The difference between a mature and a naive AAA deployment is visible in one place: whether command authorization is enforced per-command or whether everyone in an admin group gets privilege 15 and the network team calls it RBAC. TACACS+ can authorize every command against a per-user or per-group command set -- deny `configure terminal` to operators, deny `no username` to everyone, log every command:

```
group = net-operators {
 service = exec { priv-lvl = 7 }
 cmd = show { permit .* }
 cmd = configure { deny .* }
 cmd = no { permit "shutdown" deny .* }
}
```

RADIUS, by contrast, was never designed for command authorization; vendor-specific attributes (Cisco AV-pairs like `priv-lvl=15` in `cisco-av-pair`) emulate it badly, and any RADIUS-backed device administration should be treated as all-or-nothing until proven otherwise. The consequence: command logging via TACACS+ accounting (records for exec, commands, and system events) is the only reliable audit trail of who changed the network and when, and if it is not flowing to something a SOC actually reads, your change-management process is a rumor.

## Fallback, availability, and the failure-open temptation

Every AAA deployment faces the availability-versus-security tension, and the wrong resolution is everywhere. The classic misconfiguration is `aaa authentication` fallback to local accounts -- necessary in principle for out-of-band recovery -- implemented so the local account is always reachable, shares a password known to contractors, and appears in every device config. I assess this by asking what happens when the AAA server is unreachable from a given device: does the device fall back immediately, after a timeout, or never; is the local fallback account unique per device or shared; is its password rotated with anything else?

```
! the failure-open pattern I find most often
aaa authentication login VTY-ACCESS group tacacs+ local none
! ^^^^^^^^^^^^^^^^^^^^^^^ ^^^^^^ ^^^^
! primary path fallback then NO AUTH AT ALL
```

The fallback path is the design attackers actually probe, because it is the one configured under deadline pressure and reviewed least. An attacker who can suppress AAA reachability (or just waits for a WAN outage) inherits whatever the fallback was -- and on flat management networks, the suppression can be as simple as being on the right VLAN when the daemon is down.

## Protocol placement and transport reality

Both protocols have placement constraints that get ignored. RADIUS authenticates over UDP 1812/1813 (or the legacy 1645/1646), carries no meaningful per-packet integrity beyond the shared-secret MD5, and its use for 802.1X EAP is fine because EAP methods like PEAP-MSCHAPv2 or EAP-TLS provide their own tunnel -- but using the same RADIUS deployment for device administration and for EAP means one compromise and two attack surfaces. TACACS+ over TCP 49 at least encrypts the payload, but legacy deployments run it without any TLS wrapper (TACACS+ over TLS is a recent, patchily supported extension), so the obfuscation is all there is. The assessment maps every AAA client to server flows: which sources can reach the daemon, whether management VLANs restrict that reachability, whether the AAA server itself is domain-joined, and whether the daemon's admin interface is on the same server as the authentication service. Each of those is a privilege edge that appears on no architecture diagram.

## The operator's forks

AAA assessments fork on what to touch, and every fork has a tempting wrong turn. Fork one: test the secret model from config review or from a live rogue-daemon test? The tempting option is the live test -- stand up a TACACS+ daemon on a management segment and see which devices talk to it. Wrong turn without extraordinary coordination: devices that accept the rogue daemon may authenticate admin logins against it, inserting you into the production control plane. The right move is config-derived proof (secrets enumerated, reuse measured, type-7 reversible in place) plus the reachability question answered from routing tables. Fork two: how to test the fallback path? The tempting option is blocking TCP/49 to the daemon from a test device to watch the fallback fire. Wrong turn on a production device: if the fallback is failure-open, you have demonstrated that removing one ACL entry grants unauthenticated access by creating the condition -- and if the window overlaps a real AAA outage, your test is indistinguishable from the incident. The right move is the config proof plus the timeout arithmetic, live fallback tests on a lab device with the same image and template only. Fork three: command-authorization design review before or after the technical findings? The tempting option is after, because role design is "political." Wrong turn -- command authorization bounds every other finding's impact, so sequencing it after the config work inverts the risk order; it belongs on page one, with the technical gaps as evidence.

## The arithmetic of the AAA fleet

The numbers that move AAA conversations are fleet-spread numbers, because the control's value grows with its consistency. Secret arithmetic: on my last three estates, the number of distinct TACACS+ secrets in production was 1, 2, and 3 against device fleets of 400, 900, and 1,600 -- one leaked secret covered 25 to 100 percent of the device estate. Fallback arithmetic: a deployment with `local none` fallback converts a AAA-server outage of N minutes into N minutes of unauthenticated device access across every device sharing the method list -- on one estate that list covered 1,100 devices. Command-authorization arithmetic closes the argument: an operator group with privilege 7 but no command authorization still runs `enable` on stacks that do not intercept it, so the RBAC paper trail and the actual privilege boundary are different documents -- I count the gap in commands, and the count is what the role-design meeting gets shown.

## Cost accounting

The assessment is config-review-heavy and therefore quiet, but the accounting still has teeth. The review pass (config extracts, AAA daemon config, method lists, secret inventory): read-only, zero network artifacts. The reachability mapping: routing-table and firewall analysis, no packets sent. The loud steps, ranked: any live authentication test against the AAA daemon (each test login is an artifact in the AAA server's own logs -- designated test accounts only), and the fallback test discussed above (lab-only in my practice). What I refuse: no rogue daemon on production segments, no AAA reachability suppression on live devices, no lockout probing on the AAA identity store. Client-side cost: config extracts from a device sample plus the full AAA server config, roughly half a day of a network engineer; the return is a sequenced remediation backlog. One accounting line clients do not expect: the config-backup repository is part of the AAA attack surface, because that is where the secrets actually live.

## Failure modes: how AAA assessments mislead

The first failure is the type-8 illusion: the client migrates the config to type-8/9 secrets and declares the finding closed -- but the shared secret on the wire is unchanged, and the wire secret was the finding; the recovery is separating two findings that look alike (device-local credential storage versus network shared secret). The fallback failure is the timeout myth: teams believe `local` fallback only fires "after the server is really down," but the trigger includes misconfigurations, ACL changes, and routing churn -- the recovery is reading the actual timeout values and the method list order. The authorization failure is the group trap: the command sets are enforced for the groups the assessor checked, but the device has a second, undocumented method list for the console port (often `local` or nothing), so the hardening exists on VTY and evaporates on con -- the recovery is enumerating every authentication and authorization method list per line, per feature. The accounting failure is the silent audit: TACACS+ accounting is "enabled," but the daemon writes to local disk that rotates weekly -- the recovery is tracing one real command end to end into the SIEM. And the reporting failure: rating shared-secret reuse as a medium hardening item -- it is the single credential that maps to the whole fleet, and I have watched one leaked backup repository turn that row into the incident of the year.

## What good looks like, concretely

Hardening that survives an assessment has a shape: per-device unique TACACS+ secrets in a secret manager with rotation history; command authorization with deny-by-default command sets per role; TACACS+ accounting piped to a SIEM with alerts on privilege changes and on `no`-commands affecting local users; local fallback restricted to a per-device unique credential, tested annually; RADIUS used only where EAP requires it, device administration on TACACS+; and the AAA servers themselves managed as Tier-0 assets -- because they are. The cost-versus-remediation framing I put in the report:

| Finding | Attacker value | Remediation cost | Real-world friction |
|---|---|---|---|
| type-7 key storage | reversible on the config | config migration to type 8/9 or secret store | low, scriptable |
| shared secret across fleet | one leak = fleet | per-device secrets via template | medium, change window |
| no command authorization | any admin = full admin | role design + testing | high, political |
| fallback to `none` | network position = access | per-device break-glass + test | low, pure config |
| RADIUS for device admin | no command audit | move to TACACS+ | medium |
| AAA server not Tier-0 | pivot to fleet | rezone, bastion, audit | medium |

Read the table this way: the cheapest rows convert a single device compromise into a fleet compromise, which is why they anchor the remediation plan.

## Detection: the AAA server is a sensor

The AAA server is the best detection point for network-device compromise, and almost nobody uses it as one. Concrete telemetry I build on: TACACS+ accounting records (cmd accounts) streamed to the SIEM with alerts on first-time command patterns per principal -- an engineer's account suddenly running configuration commands outside change windows is the compromised-credential signature in one; authentication failure bursts per source device (a device failing AAA repeatedly is a misconfiguration or an attacker playing with its config); privilege-level changes and local-user creation commands (`username`, `enable secret`, `no username`) as named alert conditions; and flows to TCP/49 from sources outside the declared AAA client list, either a rogue device enrollment or someone probing the AAA service itself.

One pattern recurs on every telco assessment: the shared-secret inventory is always shorter than reality. On one estate the "documented" TACACS secret turned out to be one of three in production -- the others from a pre-acquisition network and an undecommissioned vendor staging deployment, all three in the same config-backup repository with helpdesk read access. AAA secrets are not configuration; they are credentials with a decade of unmanaged lifecycle, and they should live in the same vault discipline as domain admin passwords.

## What the other side would say: TACACS+/RADIUS defended at full strength, then the drift

State the defense better than the AAA vendors do. A hardened AAA deployment is a real control plane: per-command authorization with deny-by-default sets per role, per-device secrets in a vault, TCP/49 pinned to declared clients, accounting streamed to the SIEM, fallback reduced to per-device break-glass, RADIUS confined to EAP, and the AAA servers managed as Tier-0. Against that deployment, the classic kills all fail: a captured pcap yields no reusable credential, one leaked secret buys one device, and a rogue daemon finds no takers.

The bypass evolution, in the order it ran. Round one: credential theft from configs -- type-7 reversal answered by type-8 migration, though the wire secret was the real finding; vault-stored per-device secrets closed most of it. Round three: attacks on transport -- cleartext command authorization and on-path response manipulation against the obfuscated payload. Round four, current: the AAA daemon itself as the target -- a compromised daemon answers every device honestly, and no per-device secret helps because the attacker sits at the root of the trust graph. Where does the defense genuinely hold? At every device-to-server interaction where the secret model and command authorization are intact. Where it fails: the daemon and the config-backup repository -- the two places all secrets and all trust meet.

## One run, start to finish: one login, from keyboard to configure terminal

Follow operator jdoe logging into a catalyst switch via TACACS+ and running one command.

1. Connection, "keyboard -> vty": SSH lands on the vty line; the line's method list determines everything downstream.
2. Authentication START, "vty -> daemon": the switch sends the username over TCP 49, packet body XOR-obfuscated with the pseudo-pad derived from the shared secret.
3. Reply and CONTINUE, "daemon -> vty": REPLY gets PASS, the password round-trips -- an attacker holding the secret reads all of it; everyone else sees ciphertext.
4. Authorization, "authn success -> per-command checks": an Authorization REQUEST goes out; the daemon answers with priv-lvl per the command set.
5. The command, "keystroke -> decision": jdoe types `configure terminal`; a `cmd = configure { deny .* }` set returns ERROR and the command never runs.
6. Accounting, "decision -> audit trail": permit or deny, an ACCOUNTING record with the command text leaves for the daemon.
7. The defender's gap: if accounting stops at the daemon's local disk, step 6 happened for nobody; if con runs a `local` method list, a console cable bypasses the whole chain.

## The same weakness, three tiers of attacker

A script kiddie scans for TCP/49, tries public TACACS+ key-reversal tooling on any type-7 keys found in config leaks, and logs into anything that still answers with default credentials -- loud, and mostly extinct against a fleet with any hygiene.

An organized intrusion set targets the config-backup repository first:. With the secret they run a rogue daemon -- but only after mapping which devices would accept it. Defenders see, at most, a TCP/49 flow from an undeclared source.

The advanced actor skips the devices entirely:. Prediction: tier one generates failed-login noise, tier two generates one undeclared flow, tier three generates nothing until a config diff shows a change the AAA server itself reported -- which is why the daemon's own audit log is the last sensor standing.

## A detection rule for the control plane

The per-command accounting rule I deploy as the minimum viable AAA detection, in SPL over TACACS+ accounting:

```spl
index=network tacacs_action=command
| stats values(cmd) as commands count by user, device, _time
| lookup privileged_commands cmd OUTPUT is_sensitive
| where is_sensitive=1
| join user [| inputlookup change_windows.csv
 | where now() >= start AND now() <= end
 | fields user ]
| eval verdict = "sensitive command outside change window"
```

The false-positive budget: break-glass and emergency changes by on-call staff fire this rule by design -- roughly a handful per week in a large estate, each closed by matching the change ticket. What I refuse to tune away: `no username` and `username` commands from any principal outside the identity-management service account, which is the persistent-local-user signature and near-zero-FP by construction.

## What I would hunt next

Three adjacent surfaces. First, the AAA server's own admins: which identity store it binds to, whether its admins are the network admins themselves -- the daemon is Tier-0 and nobody inventories its administrators. Second, the config-backup pipeline: every tool that pulls device configs (RANCID, Oxidized, vendor clouds) holds every secret in one place with its own access model; I would audit its permissions before auditing any device. Third, the per-line method-list matrix: console, vty, HTTP/RESTCONF, and aux lines each carry their own lists, and audits that check only vty leave the rest unmeasured.

**The line I will sign: the AAA server is not a support service for the network -- it is the network's actual front door, and everything else is decoration. Judge a network by who can run `configure terminal`, not by where the firewalls are.**

## Proof of concept

`v5-poc/tacacs-radius-hardening-poc.py` is the config-review pass: it reverses Cisco type-7 keys arithmetically, detects shared-secret reuse across AAA server blocks, classifies every `aaa authentication login` method list by its fallback terminal (`none`, `local`, tacacs+), and maps which lines (con/vty/aux/http) lack a `login authentication` binding. The type-7 core:

```
seed = int(encoded[:2]); body = encoded[2:]
for i in range(0, len(body), 2):
    out.append(chr(int(body[i:i+2], 16)
        ^ ord(TYPE7_KEY[(seed + i // 2) % len(TYPE7_KEY)])))
# "key 7 08334D40081C0B0A0A00" -> printable plaintext in microseconds
```

Expected output from `--selftest`: `[HIGH][type7] key 7 08334D40081C0B0A0A00 reverses to 'ranaen}xk' -- reversible obfuscation`, `[HIGH][secret-reuse] shared secret 'same-secret-everywhere' used by 2 server blocks`, `[CRIT][fallback] method list 'VTY-ACCESS' ends in 'none' -- unauthenticated access when AAA is unreachable`, plus line-coverage gaps for con/aux/http.

## The lab

`v5-lab/tacacs-radius-hardening-lab.yml` runs the audit in a python:3.11-slim container against built-in fixtures (`--selftest`). Point the same script at extracted device configs for a read-only review; it performs no network operations of any kind.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## Past the basics

### When the estate gets big
Shared-secret rotation and authPriv migration are the known work; the senior surface is *authorization-scope drift* — TACACS+ command authorization sets that grew exception by exception until a helpdesk role can reload a core switch, and RADIUS deployments where the network policy silently trusts the NAS to enforce what the server only suggests. At scale you are auditing the authorization *matrix*, not the transport.

### Going deeper
Two lines past hardening: test the trust boundary itself (spoof a NAS, replay an accounting packet, attempt command authorization bypass when the server's shared secret is known to a compromised device — because a compromised edge device with the TACACS key is an authorization oracle), and audit the *accounting side* — commands that never reach the log because the session fell back to local authentication mid-failure. The advanced report correlates authorization policy against the job roles it actually serves, naming every edge where role and reality diverge.

### The neighboring repos
The transport-layer posture pairs with `ssl-tls-configuration-review`; the device-side fallback behavior is `network-device-credential-hygiene`; the session-integrity angle connects to `smb-relay-notes`' replay mindset.
