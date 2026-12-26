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
measure() {
  read -r w1 c1 < <(sample); sleep 60; read -r w2 c2 < <(sample)
  echo "RESULT $1: $((w2-w1)) wakeups/min, $(( (c2-c1)*1000/$(getconf CLK_TCK) )) ms CPU/min"
}
measure visible
wmctrl -c BYDLO; sleep 5
kill -0 $app; echo "windows left:"; wmctrl -l
measure hidden
kill $app
