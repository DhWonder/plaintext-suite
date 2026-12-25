# Case study: two hands-on sessions, one Contabo cluster

A passive-OSINT walkthrough of activity on an Anglerfish honeypot in December 2026.
Everything below comes from the honeypot's own logs and from public data: reverse DNS,
certificate transparency, registrar records, and public scan indexes. Nothing was
scanned or contacted on the other side. All times are UTC+2.

The honeypot poses as a small clinic's file and staff portal on the decoy domain. It
plants bait credentials and bait files, and offers a fake web shell
(`/staff/admin/term.php`) that records every command typed into it.

## 1. December 9: one operator, then a second address

`45.81.5.53` (Contabo, AS51167) reached the portal at 18:42. It logged in with
credentials leaked in a planted JavaScript file, browsed the staff docs, downloaded
bait backups, and from 18:51 worked the fake shell: 172 commands until 19:13, every one
sent with `curl/7.81.0`. The commands were classic hands-on-keyboard recon: `id`,
`sudo -n -l`, SUID search, `/etc/shadow`, SSH keys, `.bash_history`, and the planted
loot files.

While that session was still running, a second Contabo address, `169.58.33.76`,
started connecting at 19:10. At 19:15 it tried the planted backup account over SSH,
and later over FTP. That is about two minutes after `45.81.5.53` went back to fetching
the planted config file (`/assets/js/portal-config.js`, 19:12:35). The logs show the
handoff in timing and shared bait credentials; they do not prove who sat behind either
address.

## 2. December 19: one host, then a proxy pool

In the morning (09:05 to 09:15) the fake shell was driven from a pool of **271 exit
addresses**. **77** of those exits presented the same `LFSESSID` session cookie, which
is what ties them together as one operator rather than unrelated scanners. The TLS
fingerprint **JA3 `f80d3d09…`** recurred across the pool. Several exits tried the cloud
metadata endpoint `169.254.169.254`.

In the afternoon, `77.216.169.59` (also Contabo) ran the fake shell from 16:59 to
17:16: 170 commands, almost all with `python-requests/2.25.1`. The pacing was uneven,
with bursts of related commands and pauses between them, which fits an LLM-driven or
LLM-assisted operator. One command stands out: `cat /nonexistent_zzz_123` at 17:00:18.
A file that cannot exist is a cheap way to see how the shell reports errors, the kind
of check an automated agent makes before trusting output.

## 3. The pivot

The link between the sessions was reverse DNS on Contabo:

| Address | PTR |
|---|---|
| `45.81.5.53` | `mail.scjyhy.com` |
| `45.81.5.26`, `45.81.5.27` | `mail.scjingg.com` |
| `77.216.169.59` | `mail.scktyg.com` |
| `77.216.168.162` | `mail.scwjzx.com` |
| `77.216.169.60` | `mail.scktyg.com` |

The four `sc*` domains were registered within four days of each other in early January
2026, each in the evening UTC+2, which suggests one buyer. `77.216.169.60`, next to the
December 19 host and sharing its PTR name, looked like the origin that the proxy pool
was hiding.

That origin exposed **ARTEX panels on port 8787**. ARTEX is an open-source offensive
security agent framework, which fits the paced, agent-like shell behaviour. Pivoting on
the panel favicon hash **`-257999283`** led to `mail.firemeadow.com`, and from there to
**5 domains and 37 addresses**, plus the **271 proxy exits** seen on the honeypot.

```mermaid
flowchart TD
  D9[Dec 9: 45.81.5.53<br/>fake shell, curl/7.81.0] -->|bait creds, ~2 min| H[169.58.33.76<br/>SSH/FTP with bait account]
  D19A[Dec 19 morning: 271 proxy exits<br/>77 share one LFSESSID<br/>JA3 f80d3d09...] --> D19B[Dec 19 afternoon: 77.216.169.59<br/>paced shell, cat /nonexistent_zzz_123]
  D9 -->|PTR| P1[mail.scjyhy.com]
  D19B -->|PTR| P2[mail.scktyg.com]
  P1 --- P3[mail.scjingg.com]
  P2 --- P4[mail.scwjzx.com]
  P3 -. registered within 4 days .- P4
  P2 --> O[77.216.169.60<br/>unhidden origin]
  O --> A[ARTEX panels on :8787]
  A -->|favicon -257999283| F[mail.firemeadow.com]
  F --> C[5 domains / 37 IPs<br/>+ 271 proxy exits]
  D19A -. same pool .- C
```

## 4. Detection rules

The traffic-analyzer SIEM connector (`../traffic-analyzer`) turns these patterns into
alerts:

| Rule | What it catches | Seen here |
|---|---|---|
| `SESSION.COOKIE.REUSE` | one `LFSESSID`, or a truncated prefix of it, presented by several source addresses | 77 exits sharing one cookie |
| `SSRF.IMDS.PROBE` | requests naming `169.254.169.254` or another cloud metadata endpoint | pool exits and `77.216.169.59` |
| `SHELL.INTERACTIVE.BAIT` | commands typed into the fake shell | both hands-on sessions |
| `RECON.LOOT.CHAIN` | probes or downloads of `.env`, `.git`, planted backups and credential files | bait downloads on Dec 9 |
| `BRUTE.CRED.SPRAY` | many login attempts from one address against one service | credential reuse across SSH and FTP |

## 5. What this does and does not show

- Shared PTR naming, registration timing, a shared cookie and a shared favicon are
  strong links between infrastructure. They do not identify a person or an organisation.
- Proxy exits belong to whoever runs the proxy service; an exit address in the pool is
  not necessarily attacker-owned.
- Attribution beyond "the same infrastructure was used" is not claimed.
