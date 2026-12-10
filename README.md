# TACACS+ and RADIUS Hardening: who can run "configure terminal" is the real perimeter

Device administration authentication is the most under-audited control plane in enterprise networks, and my thesis after years of assessing Cisco-heavy estates is this: TACACS+ and RADIUS are deployed as an afterthought to the devices they serve, so the entire security model of "who can configure the network" rests on the least-reviewed protocol in the estate. Whoever controls authentication to the devices controls the network, full stop.

## The impersonation span: a mental model

The model that organizes AAA hardening I call the impersonation span: for any device administration path, the span is the window and breadth of access an attacker gets by impersonating the AAA layer. The span has three components, each mapping to a finding family. Secret compromise: whoever holds the TACACS+ shared secret can stand up a rogue daemon (or rogue client) and impersonate the authentication layer to every device using that secret -- the span is the whole fleet on that secret. Fallback inheritance: whoever can make the AAA daemon unreachable inherits whatever the fallback grants -- the span is whatever `local` or `none` allows, per device. Authorization void: wherever commands are not authorized per-command, the span is privilege 15 for anyone with any admin credential. The remediation question is always the same: which change shrinks the largest span for the least friction, and the cost table later on answers it row by row.

## The shared secret is the whole security model

TACACS+ encrypts the packet body -- usernames, commands, and responses -- with an obfuscation key derived from the shared secret (pseudo-pad, per RFC 8907), and RADIUS obfuscates only the User-Password attribute using an MD5-based scheme (RFC 2865, shared secret plus Request Authenticator) while everything else crosses in cleartext. In both cases the shared secret is doing nearly all the cryptographic work, and in both cases the secret is commonly weak, reused across dozens of devices, or pasted in a change-ticket from 2016. RADIUS's design deserves particular scorn: the password obfuscation predates every modern password-hashing insight by decades, and a captured pcap yields the password to offline brute force trivially. The assessment action is direct: enumerate shared secrets per device, test their strength, check for reuse across sites and across TACACS and RADIUS roles, and treat a secret reused between a lab switch and an internet-facing VPN concentrator as what it is -- a credential leak waiting for a pcap:

```
! the line that quietly holds the network together, on ten thousand devices
tacacs server AAA-PRIMARY
 address ipv4 10.0.99.10
 key 7 08334D40081C0B0A0A00    ! type-7 -- reversible obfuscation, not encryption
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

In practice I find the daemon's command sets configured once at onboarding and never revisited, so contractors and staff share the same effective privilege. RADIUS, by contrast, was never designed for command authorization; vendor-specific attributes (Cisco AV-pairs like `priv-lvl=15` in `cisco-av-pair`) emulate it badly, and any RADIUS-backed device administration should be treated as all-or-nothing until proven otherwise. The consequence: command logging via TACACS+ accounting (records for exec, commands, and system events) is the only reliable audit trail of who changed the network and when, and if it is not flowing to something a SOC actually reads, your change-management process is a rumor.

## Fallback, availability, and the failure-open temptation

Every AAA deployment faces the availability-versus-security tension, and the wrong resolution is everywhere. The classic misconfiguration is `aaa authentication` fallback to local accounts -- necessary in principle for out-of-band recovery -- implemented so the local account is always reachable, shares a password known to contractors, and appears in every device config. I assess this by asking what happens when the AAA server is unreachable from a given device: does the device fall back immediately, after a timeout, or never; is the local fallback account unique per device or shared; is its password rotated with anything else?

```
! the failure-open pattern I find most often
aaa authentication login VTY-ACCESS group tacacs+ local none
!                              ^^^^^^^^^^^^^^^^^^^^^^^ ^^^^^^ ^^^^
!                              primary path            fallback then NO AUTH AT ALL
```

The same question applies to RADIUS in admin paths: RADIUS over UDP with no retransmission discipline in older stacks made teams nervous, and nervousness got resolved by widening fallback. The fallback path is the design attackers actually probe, because it is the one configured under deadline pressure and reviewed least. An attacker who can suppress AAA reachability (or just waits for a WAN outage) inherits whatever the fallback was -- and on flat management networks, the suppression can be as simple as being on the right VLAN when the daemon is down.

## Protocol placement and transport reality

Both protocols have placement constraints that get ignored. RADIUS authenticates over UDP 1812/1813 (or the legacy 1645/1646), carries no meaningful per-packet integrity beyond the shared-secret MD5, and its use for 802.1X EAP is fine because EAP methods like PEAP-MSCHAPv2 or EAP-TLS provide their own tunnel -- but using the same RADIUS deployment for device administration and for EAP means one compromise and two attack surfaces. TACACS+ over TCP 49 at least encrypts the payload, but legacy deployments run it without any TLS wrapper (TACACS+ over TLS is a recent, patchily supported extension), so the obfuscation is all there is. The assessment maps every AAA client to server flows: which sources can reach the daemon, whether management VLANs restrict that reachability, whether the AAA server itself is domain-joined, and whether the daemon's admin interface is on the same server as the authentication service. Each of those is a privilege edge that appears on no architecture diagram.

## The operator decision path

AAA assessments fork on what to touch, and every fork has a tempting wrong turn. Fork one: test the secret model from config review or from a live rogue-daemon test? The tempting option is the live test -- stand up a TACACS+ daemon on a management segment and see which devices talk to it. Wrong turn without extraordinary coordination: devices that accept the rogue daemon may authenticate admin logins against it, inserting you into the production control plane. The right move is config-derived proof (secrets enumerated, reuse measured, type-7 reversible in place) plus the reachability question answered from routing tables. Fork two: how to test the fallback path? The tempting option is blocking TCP/49 to the daemon from a test device to watch the fallback fire. Wrong turn on a production device: if the fallback is failure-open, you have demonstrated that removing one ACL entry grants unauthenticated access by creating the condition -- and if the window overlaps a real AAA outage, your test is indistinguishable from the incident. The right move is the config proof plus the timeout arithmetic, live fallback tests on a lab device with the same image and template only. Fork three: command-authorization design review before or after the technical findings? The tempting option is after, because role design is "political." Wrong turn -- command authorization bounds every other finding's impact, so sequencing it after the config work inverts the risk order; the role design conversation belongs on page one, with the technical gaps as evidence.

## The arithmetic of the AAA fleet

The numbers that move AAA conversations are fleet-spread numbers, because the control's value grows with its consistency. Secret arithmetic: on my last three estates, the number of distinct TACACS+ secrets in production was 1, 2, and 3 against device fleets of 400, 900, and 1,600 -- one leaked secret covered 25 to 100 percent of the device estate. Type-7 arithmetic: Cisco type-7 "encryption" is reversible in well under a second -- I keep a one-liner in my notes and so does every attacker; roughly 70 percent of the legacy configs I review still carry at least one type-7 AAA key. Fallback arithmetic: a deployment with `local none` fallback converts a AAA-server outage of N minutes into N minutes of unauthenticated device access across every device sharing the method list -- on one estate that list covered 1,100 devices. Command-authorization arithmetic closes the argument: an operator group with privilege 7 but no command authorization still runs `enable` on stacks that do not intercept it, so the RBAC paper trail and the actual privilege boundary are different documents -- I count the gap in commands, and the count is what the role-design meeting gets shown.

## Opsec and cost accounting

The assessment is config-review-heavy and thus quiet, but the accounting still has teeth. The review pass (config extracts, AAA daemon config, method lists, secret inventory): read-only, zero network artifacts. The reachability mapping: routing-table and firewall analysis, no packets sent. The loud steps, ranked: any live authentication test against the AAA daemon (each test login is an artifact in the AAA server's own logs -- designated test accounts only), and the fallback test discussed above (lab-only in my practice). What I refuse: no rogue daemon on production segments, no AAA reachability suppression on live devices, no lockout probing on the AAA identity store. Client-side cost: config extracts from a device sample plus the full AAA server config, roughly half a day of a network engineer; the return is a span inventory that turns "improve AAA" into a sequenced backlog. One accounting line clients do not expect: the config-backup repository is part of the AAA attack surface, because that is where the secrets actually live.

## Failure modes: how AAA assessments mislead

The first failure is the type-8 illusion: the client migrates the config to type-8/9 secrets and declares the finding closed -- but the shared secret on the wire is unchanged, and the wire secret was the finding; the recovery is separating two findings that look alike (device-local credential storage versus network shared secret). The fallback failure is the timeout myth: teams believe `local` fallback only fires "after the server is really down," but the timeout is seconds and the trigger includes misconfigurations, ACL changes, and routing churn -- the recovery is reading the actual timeout values and the method list order, not the design intent. The authorization failure is the group trap: the command sets are enforced for the groups the assessor checked, but the device has a second, undocumented method list for the console port (often `local` or nothing), so the hardening exists on VTY and evaporates on con -- the recovery is enumerating every authentication and authorization method list per line, per feature. The accounting failure is the silent audit: TACACS+ accounting is "enabled," but the daemon writes to local disk that rotates weekly, and no human has ever read a record -- the recovery is tracing one real command end to end into the SIEM. And the reporting failure: rating shared-secret reuse as a medium hardening item -- it is the single credential that maps to the whole fleet, and I have watched one leaked backup repository turn that row into the incident of the year.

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

The AAA server is the best detection point for network-device compromise, and almost nobody uses it as one. Concrete telemetry I build on: TACACS+ accounting records (cmd accounts) streamed to the SIEM with alerts on first-time command patterns per principal -- an engineer's account suddenly running configuration commands outside change windows is the insider-threat and compromised-credential signature in one; authentication failure bursts per source device (a device failing AAA repeatedly is a misconfiguration or an attacker playing with its config); privilege-level changes and local-user creation commands (`username`, `enable secret`, `no username`) as named alert conditions; and the network-side view -- flows to TCP/49 from sources outside the declared AAA client list, either a rogue device enrollment or someone probing the AAA service itself. Plus the boring control that decides everything: config-drift monitoring that diffs running configs daily, because the attacker's first act after winning device access is usually a persistent local user, and that edit is a one-line diff nobody should catch by hand.

One pattern recurs on every telco assessment: the shared-secret inventory is always shorter than reality. On one estate the "documented" TACACS secret turned out to be one of three in production -- the second from a pre-acquisition network, the third from a vendor staging deployment nobody decommissioned, all three in the same config-backup repository with helpdesk read access. AAA secrets are not configuration; they are credentials with a decade of unmanaged lifecycle, and they should live in the same vault discipline as domain admin passwords.

**The line I will sign: the AAA server is not a support service for the network -- it is the network's actual front door, and everything else is decoration. Judge a network by who can run `configure terminal`, not by where the firewalls are.**

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
