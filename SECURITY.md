# Security policy

## Reporting a problem
Please do not open a public issue for a security problem. Use GitHub's private reporting instead: go to the
**Security** tab of this repository and choose **Report a vulnerability**. Include the RuleCheck version or commit,
your operating system and Python version, the steps to reproduce, and the config files involved, if you can
share them. Remove real addresses or names from the files first.

You should get an answer within 7 days. Once a fix is released, the report can be published with credit to you,
if you want that.

## What RuleCheck does and does not do
- **It reads files and never changes a firewall.** `compare`, `diff`, `analyze`, `export` and the web page only
  read the files you give them.
- **The one exception is `--verify`.** It loads rules into throwaway Linux network namespaces that it creates and
  deletes itself. It needs root, or WSL2 on Windows, and never touches the host's own firewall.
- **The web page stays on this computer.** `rulecheck web` listens on `127.0.0.1` only, unless you pass `--host`, and
  then it prints a warning.
  - It refuses requests whose Host or Origin header is not its own. This guards against DNS rebinding and
    cross-site requests.
  - It accepts only JSON, and caps request bodies at a fixed size.
  - It puts all config text on the page as plain text, never as HTML.
  - It loads nothing from the internet.
- **No network access and no telemetry.** RuleCheck needs no network access and collects nothing.
- **Hostile input fails cleanly.** Malformed or hostile configs must fail with a clear message, never with a wrong
  answer. The fuzz suite in `tests/hard/` tests exactly that.

## In scope
- Code execution, file access outside the files you chose, or network access caused by a config file, a
  requirements file or a web request.
- Ways around the web page's Host and Origin checks.
- A wrong verdict that hides a broken requirement. RuleCheck saying SAFE when the change is not safe is a security
  problem for its users, so please report it the same way.

## Supported versions
Only the latest release gets fixes.
