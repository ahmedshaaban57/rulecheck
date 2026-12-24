# How to use RuleCheck

RuleCheck tells you what a firewall change will do **before** you make it. You give it the rules you have now and the rules you want. It tells you which connections will stop working, which will newly open, and which rule is responsible.

It only reads files. It never logs in to a firewall and never changes one.

## 1. What it does

A firewall reads its rules from top to bottom and obeys the first one that matches. One new rule in the wrong place can cut off a whole department, even though every old rule is still there.

RuleCheck compares the two rule sets over every possible connection, then gives one of three answers:

| Verdict | Meaning | What to do |
|---|---|---|
| **SAFE** (green) | Nothing changes, or every change is one you said you expect | Go ahead with your normal process |
| **NEEDS A LOOK** (amber) | Something changes that you did not mention, or RuleCheck met something it cannot judge | Read the list and decide |
| **UNSAFE** (red) | A connection you said must work will break, or one that must stay blocked will open | Fix the change first |

On the command line, NEEDS A LOOK is written as `REVIEW`.

## 2. How it works, in one minute

1. It reads both files and turns every rule into the same simple form: from, to, service, allow or deny.
2. It treats each rule as a box in space and compares the boxes. This covers every possible IPv4 and IPv6 connection of the kinds it models (TCP, UDP and ICMP), not a sample.
3. It finds each group of connections whose decision changed, the rule that caused it, and one example packet.
4. It checks the connections you listed as important.
5. If a line is outside what it understands, it says "unknown". It never guesses, and it never calls such a change safe.

There is no artificial intelligence in the answer. The same files always give the same result.

## 3. What you need

- Python 3.10 or newer. Nothing else: no other packages, no internet connection, no administrator rights.
- A web browser, if you want the page.
- Your rules as text: the current version and the version after your change.

## 4. Start it

First get the code: on the GitHub page press **Code**, then **Download ZIP**, and unzip it. Or use `git clone`.

### Windows

1. Open the unzipped folder.
2. Double-click `START_RULECHECK.bat`.
3. A black window opens, then the page opens in your browser. Keep the black window open while you work.
4. To stop, close the black window.

To open it from the desktop next time, right-click `START_RULECHECK.bat` and choose **Send to**, then **Desktop (create shortcut)**. On Windows 11, choose **Show more options** first.

If Python is missing, the window says so and offers to open the download page. During the Python installation, tick **Add python.exe to PATH**. Then double-click the file again.

### Linux and macOS

Open a terminal in the folder and run:

```sh
python3 -m rulecheck web
```

If the page does not open by itself, open the address printed in the terminal, usually `http://127.0.0.1:8765/`. Press Ctrl+C to stop.

## 5. Try an example first

![The example buttons at the top of the page](images/step0-examples.png)

Press **Lock down the accounting server (goes wrong)**. The page fills in both configs, checks them, and shows a red UNSAFE result.

What happened: somebody added "block everyone from accounting" as the first rule. The old rule that let staff in is still there, but it is now below the new one, so it never gets its turn.

Then press **Open a new app port for one workstation** to see a green result, and **The same change, with no requirements given** to see an amber one. The change is the same in both. The only difference is whether you told RuleCheck to expect it.

## 6. Check your own change

### Step 1: put in the two configs

![The two boxes: Now and After](images/step1-configs.png)

- **Now** is the config running today.
- **After** is the config with your change.

Paste the text, press **Open file**, or drag a file onto the box. The format is detected for you. The button between the boxes swaps them.

How to get the text from your firewall:

| Firewall | Command or export |
|---|---|
| Linux iptables | `iptables-save` |
| Linux iptables, IPv6 | `ip6tables-save` |
| Linux nftables, firewalld | `nft list ruleset` |
| Ubuntu ufw | `iptables-save` |
| Cisco IOS or ASA | `show running-config` |
| Juniper Junos | `show configuration` |
| Palo Alto PAN-OS | XML config export, or `set` commands |

Real configs can contain passwords and keys. RuleCheck does not need them, so remove them before you save or share the file.

### Step 2: say what must keep working (optional)

![The requirements form and list](images/step2-requirements.png)

For each important connection, fill in one row and press **+ Add**:

1. **What is it?** A name for you, such as "Staff reach the mail server".
2. **From** and **To**: one IP address each (10.10.0.25), or a whole network (10.10.0.0/24).
3. **Type**: TCP, UDP or ping.
4. **Port**: for example 443 for HTTPS. Ping has no port.
5. **It must be**: allowed or blocked.

Also list what must stay **blocked**. That is how you catch a change that opens too much.

Without requirements RuleCheck still finds every change, but it can only say NEEDS A LOOK, because it does not know which changes you want.

### Step 3: press "Check the change"

You can also press Ctrl+Enter. Small configs take about a second. Thousands of rules can take much longer.

## 7. Read the result

![A red verdict with counters and the reasons in plain words](images/result-unsafe.png)

From top to bottom:

1. **The verdict**, in colour.
2. **Four counters**: required connections that break, changes no requirement covers, changes RuleCheck cannot judge, and changes you expect. Click one to show only that kind.
3. **Download the report**: saves the whole result as one HTML file. You can open it, print it to PDF or attach it to a change ticket.
4. **In plain words**: the main reasons, with the rule that caused each one.

![Each changed connection, before and after](images/result-changes.png)

Under that are five tabs:

| Tab | Shows |
|---|---|
| **Traffic changes** | Each changed group of connections: before, after, the deciding rules and an example packet |
| **Requirements** | Each connection you listed, and whether it is still fine |
| **Overridden rules** | Rules that never take full effect because an earlier rule gets there first |
| **Lines not understood** | Lines RuleCheck could not read, and whether they affect the answer |
| **Changed lines** | The text difference between the two files |

A green result looks like this:

![A green SAFE verdict](images/result-safe.png)

And an amber one like this:

![An amber NEEDS A LOOK verdict](images/result-review.png)

## 8. A worked example: fix the broken change

1. Load the accounting example. The verdict is UNSAFE, and the reason names rule #1, `deny-any-accounting`.
2. In the **After** box, move the line `allow-staff-accounting-https` above `deny-any-accounting`. Every rule line except the last must end with a comma.
3. Press **Check the change** again.
4. The HTTPS connection is no longer broken. One change is left: staff lose plain HTTP (port 80) to accounting. The verdict is now NEEDS A LOOK. The VPN requirement in this example stays "cannot judge", because it uses ESP, a protocol RuleCheck does not model.
5. Decide. If losing port 80 is what you want, the change is fine. If not, allow it above the deny rule.

That is the normal way to work: check, read the reason, fix, check again.

## 9. The command line

Everything on the page is also a command. Run these from the project folder.

Compare two configs and check the requirements:

```sh
python3 -m rulecheck compare --current fixtures/office/current.json \
    --proposed fixtures/office/proposed.json \
    --requirements fixtures/office/requirements.json
```

On Windows, use `py -3` in place of `python3`, and write the command on one line without the `\`.

| Command | What it does |
|---|---|
| `compare` | Checks your requirements before and after, and lists every change |
| `diff` | Lists every change. Requirements are optional |
| `analyze --config FILE` | Looks at one config and finds rules that never take effect |
| `init-requirements --config FILE -o FILE` | Writes a first requirements file from your current config |
| `check-compile --intent POLICY --compiled RULESET` | Checks that a policy compiler such as Aerleon produced what the policy says |
| `export --config FILE --format FORMAT` | Writes the rules as `cisco-ios`, `nft`, `iptables` or `ip6tables` |
| `web` | Starts the page. Add `--demo office` to open an example |

Useful options:

| Option | Meaning |
|---|---|
| `--html FILE` | Also write a one-file HTML report you can send to somebody |
| `--json` | Output for other programs |
| `--input-format FORMAT` | Set the format by hand if detection gets it wrong |
| `--acl NAME` | Choose the access list or filter, when a file has several |
| `--interfaces FILE` | Say which addresses are behind which interface, for rules that name interfaces |
| `--fail-on-change` | For scripts: `compare` exits with 1 if a requirement's result changes |
| `--fail-on-shadow` | For scripts: `analyze` exits with 1 if a rule is shadowed |

Exit codes:

| Code | Meaning |
|---|---|
| 0 | The command finished |
| 1 | It found a problem, with one of the `--fail-on` options or a failed `check-compile` |
| 2 | A file could not be used, or `check-compile` could not decide |

## 10. The requirements file

The form on the page writes this file for you. You can also write it by hand:

```json
{
  "format": "rulecheck-requirements-v1",
  "requirements": [
    {"id": "staff-https", "description": "Staff reach accounting over HTTPS",
     "src": "10.10.0.25", "dst": "10.30.0.10",
     "protocol": "tcp", "port": 443, "expect": "allow"},
    {"id": "guest-blocked", "description": "Guests never reach accounting",
     "src": "10.20.0.40", "dst": "10.30.0.10",
     "protocol": "tcp", "port": 443, "expect": "deny"}
  ]
}
```

To start from your current config instead of an empty file:

```sh
python3 -m rulecheck init-requirements --config current.rules -o requirements.json
```

Read the result before you rely on it. It describes what your config allows today, which may not be what it should allow.

## 11. Prove it with real packets (optional)

Add `--verify` to `compare`, `diff` or `check-compile`. RuleCheck then loads the rules into a real Linux kernel, inside throwaway network namespaces, sends real packets, and compares the result with its prediction. The firewall of your own computer is not touched.

It needs Linux with root:

```sh
sudo python3 -m rulecheck compare --current fixtures/office/current.json \
    --proposed fixtures/office/proposed.json \
    --requirements fixtures/office/requirements.json --verify
```

It also works on Windows with WSL2, if the Linux inside it has the tools:

```sh
sudo apt install -y python3 iproute2 nftables iptables
```

This proves how Linux behaves. It says nothing about how a Cisco, Juniper or Palo Alto device behaves.

## 12. Use it on GitHub pull requests

If your rules live in a GitHub repository, RuleCheck can check every pull request that changes them. Copy `examples/firewall-review.yml` to `.github/workflows/firewall-review.yml` in that repository, and change the file paths in it. The check fails when a requirement's result changes, and an HTML report is attached to the run.

## 13. Privacy

- The page listens on `127.0.0.1`, which means only this computer can open it.
- Your configs are not uploaded anywhere. The page loads nothing from the internet.
- Temporary files are deleted after each check.

## 14. What it cannot tell you

Read this before you rely on a SAFE result.

- **One firewall at a time.** It does not follow a connection through several devices.
- **Forwarded traffic only.** Traffic to the firewall itself (the Linux INPUT chain) is not covered.
- **The start of a connection only.** It assumes replies are let back in. Rules that depend on connection state may be "unknown".
- **Default allow is not modelled.** A Linux chain whose policy is ACCEPT gives "unknown".
- **Some common syntax is "unknown" for now**, such as address ranges and comma lists inside one iptables or nft match.
- **Applications are not recognised.** Palo Alto App-ID rules are "unknown" inside the addresses and ports they name.
- **Very large rule sets are slow.** 10,000 rules took just under two minutes on our test machine.
- **IPv6 kernel testing is smaller than IPv4.** RuleCheck agreed with a real Linux kernel on all 200 IPv6 test rule sets. IPv4 was tested on 2,600.

For the connections that matter most, also test on a staging copy of the real device.

## 15. If something goes wrong

| You see | Do this |
|---|---|
| "Python 3.10 or newer is needed" | Install Python from python.org, tick **Add python.exe to PATH**, and start again |
| The page does not open | Copy the address printed in the window into your browser |
| Port 8765 is in use | RuleCheck tries the next port by itself. Use the address it prints |
| "Fill in both boxes first" | Both Now and After need text |
| "Could not check: ..." | The message names the file and usually the line. Fix that line |
| The wrong format was detected | Open **Advanced settings** and choose the **File format** |
| Many "unknown" results | Open **Lines not understood** to see which lines and why |
| NEEDS A LOOK for a change you want | Add requirements that describe it. One requirement covers one connection, so a change to a whole network stays amber |
| "PyYAML is needed" | Only for Aerleon policies: `python3 -m pip install pyyaml` |

## 16. Supported formats

RuleCheck JSON, `iptables-save`, `ip6tables-save`, nftables (including rules made by firewalld), Aerleon YAML, Cisco IOS, Cisco ASA, Juniper Junos and Palo Alto PAN-OS. Rules made by ufw are read through `iptables-save`.

The full list of options and the exact limits are in [docs/REFERENCE.md](../docs/REFERENCE.md).
