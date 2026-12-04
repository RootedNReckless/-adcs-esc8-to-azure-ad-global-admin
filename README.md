# Security Research Write-ups

Technical write-ups from authorized penetration testing engagements, published
for defensive awareness, education, and security-community knowledge sharing.

All content is sanitized: real host names, IP addresses, domains, account names,
credentials, and hashes have been replaced with placeholders (for example
`corp.local`, `[DOMAIN-USER]`, `[DC-IP]`, `[AZURE-TENANT]`, `[HASH REDACTED]`).
Nothing here identifies a real client or exposes real secrets.

## ⚠️ Legal & Ethical Notice

Everything in this repository describes work performed during **authorized**
engagements conducted under a signed Statement of Work and Rules of Engagement,
against explicitly scoped targets.

These techniques are shared for **defensive and educational purposes only**.
Do **not** use them against any system you do not have explicit written
authorization to test. Unauthorized access to computer systems is illegal in
most jurisdictions.

The author accepts no liability for misuse of this material.

## Write-ups

| Write-up | Summary |
|----------|---------|
| [On-Prem to Cloud: ADCS Attack Chain](./on-prem-to-cloud-adcs-attack-chain.md) | Full chain from a single low-privileged domain user to confirmed Azure AD Global Admin compromise — ADCS ESC8 NTLM relay → DCSync → Golden Ticket → Azure AD Connect / Seamless SSO (AZUREADSSOACC$) cloud pivot. Includes detection IOCs and phase-by-phase defensive mitigations. |

## Topics Covered

- Active Directory Certificate Services (ADCS) ESC6 / ESC8
- NTLM relay and authentication coercion
- DCSync and credential extraction
- Kerberos Golden / Silver Ticket forgery
- Hybrid identity (Azure AD Connect) attack paths — PHS, Seamless SSO
- Detection, indicators of compromise, and remediation guidance

## License

The write-ups in this repository are licensed under
[CC BY 4.0](./LICENSE). You may share and adapt the material with attribution.
