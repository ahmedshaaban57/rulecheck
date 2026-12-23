## Suite 5: scale

Each command runs in its own process (cap 900 s); peak RSS from wait4 rusage; Python 3.13.18, 4 CPUs. A case passes when the command finishes inside the cap without a traceback (exit 0 = no change/finding, 1 = changes reported, 2 = input rejected).

| rules | format | command | wall s | peak RSS MB | exit | note |
|---|---|---|---|---|---|---|
| 500 | json | diff | 0.25 | 31.5 | 0 |  |
| 500 | json | compare | 0.25 | 31.9 | 0 |  |
| 500 | json | analyze | 0.3 | 26.2 | 0 |  |
| 500 | iptables | diff | 0.25 | 32.8 | 0 |  |
| 500 | iptables | compare | 0.3 | 33.2 | 0 |  |
| 500 | iptables | analyze | 0.3 | 26.2 | 0 |  |
| 5000 | json | diff | 28.09 | 211.7 | 0 |  |
| 5000 | json | compare | 24.8 | 215.0 | 0 |  |
| 5000 | json | analyze | 8.23 | 60.4 | 0 |  |
| 5000 | iptables | diff | 26.71 | 218.2 | 0 |  |
| 5000 | iptables | compare | 25.96 | 221.4 | 0 |  |
| 5000 | iptables | analyze | 9.19 | 63.5 | 0 |  |
| 10000 | json | diff | 105.13 | 290.8 | 0 |  |
| 10000 | json | compare | 110.24 | 296.8 | 0 |  |
| 10000 | json | analyze | 26.57 | 93.1 | 0 |  |
| 10000 | iptables | diff | 113.37 | 304.9 | 0 |  |
| 10000 | iptables | compare | 109.35 | 309.6 | 0 |  |
| 10000 | iptables | analyze | 27.16 | 101.3 | 0 |  |

18 of 18 runs finished inside the cap without a traceback.
