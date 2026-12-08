#!/bin/bash
# Run all libpgpr fuzzers in parallel: fuzz/run.sh SECONDS [builddir]
T=${1:-600}; B=${2:-$(cd "$(dirname "$0")/.." && pwd)/build-fuzz}
cd "$B" || exit 1
mkdir -p corpus findings logs
for b in gcrypt openssl; do
  for t in pubkey signature armor merge; do
    c=corpus/$t-$b; mkdir -p $c findings/$t-$b
    [ -n "$(ls -A $c)" ] || cp seeds/$t/* $c/
    len=8192; [ $t = armor ] && len=16384
    ./fuzz_$t-$b $c -max_total_time=$T -max_len=$len -timeout=10 -rss_limit_mb=1500 \
      -artifact_prefix=findings/$t-$b/ -print_final_stats=1 > logs/$t-$b.log 2>&1 &
  done
done
wait
for l in logs/*.log; do
  printf '%-20s %s\n' "$(basename $l .log)" "$(grep -E '^stat::number_of_executed_units|^stat::new_units_added' $l | awk '{printf "%s ", $2}') $(grep -oE 'cov: [0-9]+' $l | tail -1) findings=$(ls findings/$(basename $l .log) | wc -l)"
done
