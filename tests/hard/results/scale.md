## Suite 5: scale

Each command runs in its own process (cap 900 s); peak RSS from wait4 rusage (peak working set on Windows); Python 3.13.18, 4 CPUs. A case passes when the command finishes inside the cap without a traceback (exit 0 = no change/finding, 1 = changes reported, 2 = input rejected).

| rules | format | command | wall s | peak RSS MB | exit | note |
|---|---|---|---|---|---|---|
| 500 | json | diff | 0.2 | 32.1 | 0 |  |
| 500 | json | compare | 0.2 | 32.6 | 0 |  |
| 500 | json | analyze | 0.3 | 23.4 | 0 |  |
| 500 | iptables | diff | 0.25 | 33.3 | 0 |  |
| 500 | iptables | compare | 0.25 | 33.7 | 0 |  |
| 500 | iptables | analyze | 0.3 | 24.1 | 0 |  |
| 5000 | json | diff | 9.78 | 213.8 | 0 |  |
| 5000 | json | compare | 9.88 | 216.6 | 0 |  |
| 5000 | json | analyze | 6.82 | 60.4 | 0 |  |
| 5000 | iptables | diff | 10.79 | 220.0 | 0 |  |
| 5000 | iptables | compare | 10.59 | 223.1 | 0 |  |
| 5000 | iptables | analyze | 7.28 | 64.6 | 0 |  |
| 10000 | json | diff | 34.77 | 296.3 | 0 |  |
| 10000 | json | compare | 35.57 | 300.7 | 0 |  |
| 10000 | json | analyze | 19.87 | 95.1 | 0 |  |
| 10000 | iptables | diff | 35.87 | 308.7 | 0 |  |
| 10000 | iptables | compare | 36.22 | 313.6 | 0 |  |
| 10000 | iptables | analyze | 20.87 | 103.4 | 0 |  |

18 of 18 runs finished inside the cap without a traceback.
