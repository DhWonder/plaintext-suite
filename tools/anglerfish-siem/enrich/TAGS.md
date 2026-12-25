# Anglerfish traffic tags

Tags are for **sorting and filtering in Grafana**. They never page.
CloudWatch alarms stay responsible for planted-cred success / bait reveals.

Edit rules in `tag_rules.yaml`. Re-run:

```bash
python3 enrich/enrich.py --root . --report
# or just: ./export-from-cloudwatch.sh
```

## Loki labels (low cardinality)

| Label | Values |
|---|---|
| `actor_class` | `self_test` · `research_scanner` · `botnet` · `mass_scanner` · `targeted_candidate` |
| `intent` | strongest intent on the event (see below) |
| `network` | `cloud` · `residential` · `unknown` |

IPs, user-agents, paths stay inside the JSON (`| json`), never as labels.

## `tags` (multi-valued, inside JSON)

### known_campaign
| Tag | Meaning |
|---|---|
| `campaign:redtail` / `redtail` | RedTail loader (body sha256, Apache `/%2e`→`/bin/sh`, 217.60.102.5 / 130.12.180.51, `libredtail-http`, libssh2+username list) |
| `campaign:androxgh0st` / `androxgh0st` | Androxgh0st Laravel `.env` harvester (`0x[]=androxgh0st`) |
| `campaign:mirai_telnet` / `mirai_telnet` | Mirai-style telnet `/bin/busybox` probe |
| `campaign:synology_fingerprint` / `synology_fingerprint` | Hits on DSM login assets (`/webman/login.cgi`, `/scripts/synology/…`) |
| `campaign:libssh_spray` / `libssh_spray` | Mass SSH spray with `SSH-2.0-libssh_0.7.4` |

### scanner_type
| Tag | Meaning |
|---|---|
| `scanner:censys` `shodan` `leakix` `modat` `onyphe` `binaryedge` `zgrab` `internet_measurement` `forestengine` `paloalto_xpanse` `genome_crawler` `softsec_research` `fossick` `odin` `zern` `infrawatch` `visionheight` `nmap` `fingerprintx` | Research / internet-measurement scanners (UA, SSH banner, or ASN org) |
| `scanner:synology` | Synology fingerprinting (also sets campaign tag) |
| `scanner:mass_exploit` | Generic exploit paths (`/.env`, `/wp-login`, `/cgi-bin/`, …) |
| `scanner:cred_spray` | Auth attempts (fail) |

### network
| Tag / label | Meaning |
|---|---|
| `network=cloud` | ASN/org or CIDR matches AWS/GCP/Azure/DO/Vultr/Linode/OVH/Hetzner/Tencent/… |
| `network=residential` | Has ASN but not in cloud list (ISP / home) |
| `network=unknown` | No ASN hit |

Offline DB: `enrich/ip2asn-v4.tsv.gz` from [iptoasn.com](https://iptoasn.com/) (refresh weekly: `curl -LO https://iptoasn.com/data/ip2asn-v4.tsv.gz`).

### intent / targeting
| Tag | Meaning |
|---|---|
| `page_view_only` | GET `/` / favicon / robots only |
| `login_attempt` | Auth / credential present |
| `decoy_themed_creds` | Username/password mentions the decoy brand / Synology theme (not planted) |
| `planted_cred_success` | `auth_ok` with planted login |
| `bait_access` | Gotcha / bait file read |
| `multi_service` | Same IP across ≥2 of ssh/http/https/ftp/telnet/smtp (stateful) |
| `returning_visitor` | Seen on ≥2 UTC calendar days (stateful sqlite) |
| `domain_host` | Host/SNI is the decoy domain (DNS/CT path — stronger human signal) |
| `ip_host` | Host is the bare honeypot IP |
| `https_redirect` | Sensor served the domain HTTP→HTTPS redirect |

### self / lab
| Tag | Meaning |
|---|---|
| `self_test` | Your own addresses and test egress listed under `self:` in `tag_rules.yaml` (empty apart from loopback in this copy), `probe_softfail` / `zzzznobody*`, `blue-smoke-verify/` UA |

### actor_class (priority order)
1. `self_test` — our own traffic  
2. `research_scanner` — Censys/Shodan/LeakIX/…  
3. `botnet` — RedTail / Androxgh0st / Mirai / libssh spray  
4. `mass_scanner` — everything else noisy  
5. `targeted_candidate` — planted success, bait access, or themed creds (and not self/research); or returning+login+domain / multi_service+login+domain  

## State

`enrich/state.sqlite` remembers IP→days and IP→services so `returning_visitor` / `multi_service` survive across cron runs. Safe to delete to reset.
