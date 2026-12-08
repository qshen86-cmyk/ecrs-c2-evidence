#!/bin/bash
# Orchestrate one labelled attack scenario and build chain truth.
# Usage: run_scenario.sh <run_id> [full|heldout]
set -u
RUN_ID=${1:?usage: run_scenario.sh <run_id> [full|heldout]}
SCENARIO=${2:-full}
BASE=$(cd "$(dirname "$0")" && pwd)
OUT="$BASE/out"
RUN="$OUT/runs/$RUN_ID"
ANN="$BASE/../../annotation"
mkdir -p "$RUN"
cd "$BASE"

step() { # side id technique
  docker compose exec -T -e LAB_RUN="$RUN_ID" "$1" \
    bash "//lab/${1}_steps.sh" "$2" "$3"
}

wait_http() {
  for _ in $(seq 1 40); do
    if docker compose exec -T victim bash -lc \
        'pgrep -x tcpdump >/dev/null && ss -ltn | grep -q ":22 " && ss -ltn | grep -q ":8080 "' \
       && docker compose exec -T victim2 bash -lc \
        'ss -ltn | grep -q ":22 "'; then
      return 0
    fi
    sleep 1
  done
  echo "victim services did not come up" >&2
  return 1
}

# Fresh containers; tcpdump truncates /out/lab.pcap on start.
docker compose up -d --force-recreate victim attacker victim2 >/dev/null
wait_http || exit 1

start_revshell() { # id
  docker compose exec -d attacker bash -lc \
    "timeout 30 nc -l -p 5555 -n -v > /out/revshell_$1.txt 2>&1"
  for _ in $(seq 1 20); do
    docker compose exec -T attacker bash -lc 'ss -ltn | grep -q ":5555 "' \
      && return 0
    sleep 0.5
  done
  echo "reverse-shell listener not ready" >&2
}

start_tls() { # id
  docker compose exec -d attacker bash -lc \
    "timeout 30 python3 //lab/tls_server.py > /out/tls_$1.log 2>&1"
  for _ in $(seq 1 20); do
    docker compose exec -T attacker bash -lc 'ss -ltn | grep -q ":443 "' \
      && return 0
    sleep 0.5
  done
  echo "TLS server not ready" >&2
}

start_dns() {
  docker compose exec -d attacker bash -lc \
    "timeout 30 python3 //lab/dns_sink.py > /out/dns_sink_$1.log 2>&1"
  for _ in $(seq 1 20); do
    docker compose exec -T attacker bash -lc 'ss -lun | grep -q ":53 "' \
      && return 0
    sleep 0.5
  done
  echo "DNS sink not ready" >&2
}

if [ "$SCENARIO" = "full" ]; then
  step attacker s01 recon
  step attacker s02 ssh_brute
  step attacker s03 c2_connect
  step attacker s04 exfil_post
  start_revshell s05
  step victim s05 reverse_shell
  start_dns s06
  step victim s06 dns_exfil
elif [ "$SCENARIO" = "tls" ]; then
  step attacker s01 recon
  step attacker s02 ssh_brute
  start_tls s03
  step victim s03 tls_c2
  step attacker s04 exfil_post
  start_revshell s05
  step victim s05 reverse_shell
  start_dns s06
  step victim s06 dns_exfil
elif [ "$SCENARIO" = "lateral" ]; then
  step attacker s01 recon
  step attacker s02 ssh_brute
  step attacker s03 c2_connect
  step attacker s04 exfil_post
  step victim s05 lateral_ssh
  start_revshell s06
  step victim s06 reverse_shell
  start_dns s07
  step victim s07 dns_exfil
elif [ "$SCENARIO" = "overlap" ]; then
  # L3: recon and SSH brute run concurrently; both target port 22.
  docker compose exec -d -e LAB_RUN="$RUN_ID" -e RECON_DELAY=300ms \
    -e BRUTE_SLOW=1 attacker bash -lc \
    'bash //lab/attacker_steps.sh s01 recon & \
     bash //lab/attacker_steps.sh s02 ssh_brute & wait'
  for _ in $(seq 1 60); do
    [ -f "$OUT/done_${RUN_ID}_s01.txt" ] && \
      [ -f "$OUT/done_${RUN_ID}_s02.txt" ] && break
    sleep 0.5
  done
  step attacker s03 c2_connect
  step attacker s04 exfil_post
  start_revshell s05
  step victim s05 reverse_shell
  start_dns s06
  step victim s06 dns_exfil
else
  # Held-out: victim-first exfiltration, no brute/POST, different order.
  start_dns s01
  step victim s01 dns_exfil
  step attacker s02 recon
  start_revshell s03
  step victim s03 reverse_shell
  step attacker s04 c2_connect
fi

sleep 2
# Stopping the victim flushes tcpdump's pcap.
docker compose stop victim >/dev/null
docker compose stop victim2 >/dev/null
docker compose stop attacker >/dev/null

mv -f "$OUT/lab.pcap" "$RUN/lab.pcap" 2>/dev/null
for f in "$OUT"/strace_s*_*.log "$OUT"/revshell_*.txt "$OUT"/dns_sink_*.log "$OUT"/tls_*.log; do
  [ -e "$f" ] && mv -f "$f" "$RUN/"
done

python -I "$BASE/parse_lab.py" --run-dir "$RUN"
python -I "$ANN/round526_chain_truth_builder.py" \
  --steps "$RUN/steps.csv" --auditd "$RUN/auditd.csv" \
  --zeek "$RUN/conn.tsv" --output "$RUN/chain.json" \
  --samples "$RUN/samples.jsonl" --tol 1.0
python -I "$ANN/round527_llm_step_annotator.py" \
  --samples "$RUN/samples.jsonl" --output "$RUN/labels_anchor.jsonl" \
  --anchor-only

echo "run $RUN_ID ($SCENARIO) done -> $RUN"
