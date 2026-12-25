Put the honeypot exports here: events.jsonl, reveals.jsonl, sessions.jsonl.

export-from-cloudwatch.sh pulls them from CloudWatch, writes *.raw.jsonl, then enrich.py
tags them into *.jsonl. tail-cloudwatch.py appends new lines incrementally.
Promtail tails events.jsonl, reveals.jsonl, sessions.jsonl and traffic-analyzer.log.

Nothing in this folder is committed except this note.
