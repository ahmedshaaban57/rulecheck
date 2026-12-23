"""Time and peak memory of one RuleCheck command in a child process (resource.getrusage)."""
import resource, subprocess, sys, time
t = time.perf_counter()
p = subprocess.run([sys.executable, "-m", "rulecheck"] + sys.argv[1:], capture_output=True, text=True)
dt = time.perf_counter() - t
rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
print(f"{dt:.2f}s {rss/1024:.0f}MB rc={p.returncode} | {p.stdout.splitlines()[0][:90] if p.stdout else p.stderr[-200:]}")
