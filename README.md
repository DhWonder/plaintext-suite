# plaintext-suite

[![CI](https://github.com/DhWonder/plaintext-suite/actions/workflows/ci.yml/badge.svg)](https://github.com/DhWonder/plaintext-suite/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)


Security tools that read, explain, and do not guess.

## Still a work in progress

Small tools for small businesses. Each one does a specific job, runs on its own without
a service behind it, and says what it found in plain English, including when the
honest answer is "I cannot tell you that." Every tool has its own README with its
limitations written down.

## The tools

| Tool | Language | What it does |
|------|----------|--------------|
| [traffic-analyzer](tools/traffic-analyzer) | Python | A lightweight SIEM detection engine as well as a packet tool. Its Anglerfish connector reads honeypot JSONL logs and raises alerts from five correlation rules: `SESSION.COOKIE.REUSE`, `SHELL.INTERACTIVE.BAIT`, `RECON.LOOT.CHAIN`, `BRUTE.CRED.SPRAY` and `SSRF.IMDS.PROBE`. It still reads captures and live traffic, and includes a packet browser with Wireshark style filters and a browser UI. |
| [email-checker](tools/email-checker) | Python | Is this email a scam, is the attachment safe to open, where do its links actually go, can the sender's domain be forged, and has this password or address been leaked? One verdict, and the message never leaves your machine. |
| [domain-checker](tools/domain-checker) | Python | Can a criminal send email pretending to be this business? Checks SPF, DMARC, and probes a list of common DKIM selectors. See also [spoof-proof](https://github.com/DhWonder/redline-suite/tree/main/tools/spoof-proof), the red-team demo companion. |
| [backup-checker](tools/backup-checker) | shell | Verifies backups actually ran, and that they can actually restore. |
| [system-checker](tools/system-checker) | C + PowerShell | What is this machine (make, OS, processor, memory, graphics, disks, network, real or virtual) and is anything wrong with it. C for Linux, PowerShell for Windows, same report from both. |
| [link-cleaner](tools/link-cleaner) | C + shell | Takes the tracking off a link before you send it. Campaign tags, click identifiers, affiliate tags, share tokens and highlighted-sentence fragments, plus the redirectors that wrap a link only to record the click. Watches the clipboard if you want it to. |
| [exposure-checker](tools/exposure-checker) | C | What can reach this machine, and what is behind each door. Names the program holding every open port, tells a loopback service apart from a genuinely open one, and says whether "every network" includes the internet. Reads `/proc`; scans nothing. |
| [iot-recon](tools/iot-recon) | Python | Authorized IoT assessment: finds a smart device's ports, services and UPnP details, matches known CVEs from an offline database, and names the most likely way each device gets owned. Acts only on targets you name; everything intrusive is opt-in. |

Most of them can email you when they find something, which is the difference between
a tool that answers a question and one that watches for you. It is off
until you set it up and ask for it, it goes through your own mail server, and
[`tools/notifications`](tools/notifications) says exactly what ends up in the
message. That is the only part of the suite that sends anything anywhere.

Start with **traffic-analyzer** and the SIEM pipeline it feeds. The connector reads
the Anglerfish honeypot's logs and turns them into alerts you can follow in the
browser UI. The pipeline and a worked example, a case study that follows two
hands-on sessions back to shared infrastructure, live in the anglerfish repo:
[anglerfish/siem](https://github.com/DhWonder/anglerfish/tree/main/siem).

![traffic-analyzer browser UI showing Anglerfish SIEM alerts](docs/traffic-analyzer-ui.png)

## Two rules the newer work follows

**Ask more than one database, and cross the answers.** Where a tool asks something
outside itself, whether an address is a known attacker or a link goes somewhere real, it
asks several sources and says who said what. One database is a rumour; several that
agree are a finding. The disagreements matter most: an address VirusTotal calls
malicious that GreyNoise names as a known scanner is internet wide noise, not an attack
aimed at you, and a tool that only asked one of them would have told you the wrong
thing. The free sources are asked first, so these checks work with no account anywhere.

**Never a silent wrong answer.** A filter that will not parse is refused with the
reason, rather than quietly showing an empty list, because an empty list is how somebody
concludes there was no attack. "Nobody has heard of this address" is reported as
unknown, never as safe. When a limit is hit or a source is down, the tool says so
instead of presenting partial results as complete.

## Moved to their own repos

Two bigger projects that started here now live on their own:
[anglerfish](https://github.com/DhWonder/anglerfish), a deception honeypot that looks
like a small organisation's exposed file server, and
[tun-vpn](https://github.com/DhWonder/tun-vpn), a working VPN in C89 with an encrypted
UDP tunnel. The SIEM pipeline for Anglerfish logs (Grafana, Loki and Promtail) and
its case study live there too, in
[anglerfish/siem](https://github.com/DhWonder/anglerfish/tree/main/siem).

## Running them

The Python tools need no dependencies beyond the standard library. Each folder's
README has the exact command. `system-checker` builds with `make`.

## How this was built

Written with help from Claude and Grok. They drafted code and first drafts of
the docs. Every design decision, test run, and deployment was mine, and nothing
went in unread.

## License

MIT, all of it. Use it, change it, ship it. No strings.
