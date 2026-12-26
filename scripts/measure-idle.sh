set -eu
cd "$(dirname "$0")/../.."
/usr/bin/python3 tools/scripts/watcher.py & openbox & sleep 2
"$1" --mock & app=$!
sleep 8
wmctrl -l
sample() { # wakeups (voluntary switches of all threads) and CPU ticks
  cat /proc/$app/task/*/status | awk '/^voluntary_ctxt/{s+=$2} END{printf "%d ", s}'
  awk '{print $14+$15}' /proc/$app/stat
}
threads() {
  for t in /proc/$app/task/*; do
    echo "$(basename "$t") $(cat "$t/comm" | tr ' ' '_') $(awk '/^voluntary_ctxt/{print $2}' "$t/status")"
  done | sort
}
measure() {
  threads > before.txt
  read -r w1 c1 < <(sample); sleep 60; read -r w2 c2 < <(sample)
  threads > after.txt
  join before.txt after.txt | awk '$5!=$3{print "THREAD", $2, $5-$3}'
  echo "RESULT $1: $((w2-w1)) wakeups/min, $(( (c2-c1)*1000/$(getconf CLK_TCK) )) ms CPU/min"
}
measure visible
wmctrl -c BYDLO; sleep 5
kill -0 $app; echo "windows left:"; wmctrl -l
measure hidden
sudo timeout 6 strace -f -tt -k -p $app 2>&1 | cut -c1-180 | head -150 || true
kill $app
