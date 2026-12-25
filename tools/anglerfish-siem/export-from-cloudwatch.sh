#!/usr/bin/env bash
# Export anglerfish CloudWatch streams → ./logs/*.jsonl, enrich tags, feed Promtail.
# Needs: aws CLI (with read access to the log group), jq, python3, PyYAML.
# Region: us-east-1. Tags are for Grafana filtering — never pages / never touches alarms.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
OUT="$ROOT/logs"
REGION="${AWS_REGION:-us-east-1}"
GROUP="${CW_GROUP:-/anglerfish/sessions}"
# Stream names are <instance-id>/<events|reveals|sessions-legacy>.
# Set STREAM_PREFIX to your instance id (the part before the slash).
: "${STREAM_PREFIX:?set STREAM_PREFIX to your instance id, e.g. STREAM_PREFIX=i-xxxxxxxxxxxxxxxxx}"
# Optional: set AWS_PROFILE to pick a named AWS CLI profile.
AWS=(aws)
if [ -n "${AWS_PROFILE:-}" ]; then
  AWS=(aws --profile "$AWS_PROFILE")
fi

mkdir -p "$OUT"
pull_stream() {
  local name="$1" outfile="$2"
  local tok="" nt r
  : > "$outfile"
  echo "Pulling $GROUP / $STREAM_PREFIX/$name → $outfile"
  while :; do
    if [ -z "$tok" ]; then
      r=$("${AWS[@]}" logs get-log-events --region "$REGION" \
        --log-group-name "$GROUP" \
        --log-stream-name "$STREAM_PREFIX/$name" \
        --start-from-head --output json)
    else
      r=$("${AWS[@]}" logs get-log-events --region "$REGION" \
        --log-group-name "$GROUP" \
        --log-stream-name "$STREAM_PREFIX/$name" \
        --start-from-head --next-token "$tok" --output json)
    fi
    echo "$r" | jq -r '.events[].message // empty' >> "$outfile"
    nt=$(echo "$r" | jq -r .nextForwardToken)
    [ "$nt" = "$tok" ] && break
    tok=$nt
  done
  wc -l "$outfile"
}

pull_stream events   "$OUT/events.jsonl"
pull_stream reveals  "$OUT/reveals.jsonl"
# Optional: session summaries (legacy stream name)
pull_stream sessions-legacy "$OUT/sessions.jsonl" || true

# Keep an untagged copy for re-enrich / debugging, then tag in place.
for f in events reveals sessions; do
  if [ -s "$OUT/$f.jsonl" ]; then
    cp -f "$OUT/$f.jsonl" "$OUT/$f.raw.jsonl"
  fi
done

echo "Enriching tags (actor_class / campaigns / intent / network)…"
python3 "$ROOT/enrich/enrich.py" --root "$ROOT" --report | tee -a "$ROOT/enrich/export-enrich.log"
echo "Done. Promtail will pick up new lines automatically (or restart: docker compose restart promtail)."
