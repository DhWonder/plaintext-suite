# anglerfish-siem

A small, free SIEM pipeline for [Anglerfish](https://github.com/DhWonder/anglerfish)
honeypot logs and [traffic-analyzer](../traffic-analyzer) alerts: Grafana, Loki and
Promtail in Docker, plus a Python enricher that tags every line before it is stored.

This folder is only the log pipeline. The honeypot itself lives in its own repository.

## Architecture

```mermaid
flowchart LR
  HP[Anglerfish sensor<br/>CloudWatch Logs] -->|export-from-cloudwatch.sh<br/>tail-cloudwatch.py| RAW[logs/*.raw.jsonl]
  TA[traffic-analyzer<br/>live --log] --> TAL[logs/traffic-analyzer.log]
  RAW --> EN[enrich/enrich.py<br/>tag_rules.yaml + ASN db]
  EN --> TAG[logs/events.jsonl<br/>logs/reveals.jsonl<br/>logs/sessions.jsonl]
  TAG --> PT[Promtail]
  TAL --> PT
  PT --> LK[Loki]
  LK --> GF[Grafana<br/>dashboards + alert rules]
```

1. **Collect.** `export-from-cloudwatch.sh` pulls the honeypot streams from CloudWatch
   once (history). `tail-cloudwatch.py` then appends only new lines, keeping a forward
   token per stream in `logs/.cw_state.json`. traffic-analyzer writes its own alert log.
2. **Enrich.** `enrich/enrich.py` reads `enrich/tag_rules.yaml` and adds `actor_class`,
   `intent`, `network` and a list of `tags` to every record: known campaigns, research
   scanners, planted-credential success, bait access, returning visitors and so on.
   `enrich/TAGS.md` explains every tag. Network class comes from the offline
   [iptoasn.com](https://iptoasn.com/) database.
3. **Ship.** Promtail tails the enriched JSONL files and the traffic-analyzer alert log
   and pushes them to Loki. Only low-cardinality fields become labels; addresses, paths
   and user agents stay inside the JSON and are queried with `| json`.
4. **See and alert.** Grafana loads the Loki datasource, two dashboards (Anglerfish
   traffic tags, traffic-analyzer alerts) and three alert rules from
   `grafana/provisioning/`.

## Quickstart

```bash
sudo apt install -y docker.io docker-compose-v2 jq python3-yaml   # or your distro's equivalents
cd tools/anglerfish-siem

# optional: offline ASN database for network=cloud / residential
curl -Lo enrich/ip2asn-v4.tsv.gz https://iptoasn.com/data/ip2asn-v4.tsv.gz

# edit enrich/tag_rules.yaml: your decoy domain, honeypot IPs, planted credentials,
# and your own addresses under self:

export GRAFANA_ADMIN_PASSWORD='choose-a-password'
docker compose up -d
```

Open http://localhost:3000 and log in as `admin` with the password you set
(`changeme` if you did not set one; change it). Dashboards are in the **Anglerfish**
folder.

Get logs in:

```bash
# one-off history pull from CloudWatch (needs the aws CLI, read-only log access)
STREAM_PREFIX=i-xxxxxxxxxxxxxxxxx ./export-from-cloudwatch.sh

# then keep up incrementally (or install systemd/anglerfish-cw-sync.{service,timer})
python3 tail-cloudwatch.py --init
python3 tail-cloudwatch.py

# re-tag everything after changing tag_rules.yaml
python3 enrich/enrich.py --root . --report
```

Environment variables:

| Variable | Used by | Default |
|---|---|---|
| `GRAFANA_ADMIN_PASSWORD` | docker-compose.yml | `changeme` |
| `AWS_REGION` | export and tail scripts | `us-east-1` |
| `CW_GROUP` | export and tail scripts | `/anglerfish/sessions` |
| `STREAM_PREFIX` | export-from-cloudwatch.sh | required, your instance id |
| `AWS_PROFILE` | export and tail scripts | unset (default AWS CLI credentials) |

To feed traffic-analyzer alerts into the same Loki:

```bash
sudo python3 ../traffic-analyzer/traffic_analyzer.py live any --log "$PWD/logs/traffic-analyzer.log"
# or replay a capture without a network card:
python3 ../traffic-analyzer/traffic_analyzer.py replay capture.pcap --log "$PWD/logs/traffic-analyzer.log"
```

Stop with `docker compose down` (keeps data) or `docker compose down -v` (wipes it).

## Case study

[CASE-STUDY-CONTABO-ARTEX.md](CASE-STUDY-CONTABO-ARTEX.md) walks through two hands-on
sessions on the honeypot and the passive OSINT that linked them.

## Files

```
docker-compose.yml          Loki, Promtail, Grafana
loki/local-config.yaml      single-node Loki, filesystem storage
promtail/config.yml         tails logs/*.jsonl and logs/traffic-analyzer.log
enrich/enrich.py            tagger
enrich/tag_rules.yaml       tag rules (placeholders for your domain, IPs, bait credentials)
enrich/TAGS.md              what each tag means
export-from-cloudwatch.sh   one-off CloudWatch history export + enrich
tail-cloudwatch.py          incremental CloudWatch sync + enrich
systemd/                    optional user timer that runs the incremental sync every minute
grafana/provisioning/       datasource, dashboards, alert rules
logs/README.txt             where the log files go (logs themselves are gitignored)
```

## Limits

- Single node, no authentication in front of Loki: keep ports 3000 and 3100 on
  localhost or a VPN.
- Tags are for filtering and sorting. Treat them as hints, not verdicts.
- The CloudWatch scripts assume stream names of the form `<instance-id>/<name>`.

## Credits

Built with help from Claude and Grok.

MIT licensed, same as the rest of the suite.
