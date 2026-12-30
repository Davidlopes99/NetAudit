# NetAudit

NetAudit is a collaborative **Python CLI** for collecting basic TCP reachability observations in an authorized IPv4 environment and generating structured text reports for manual review. It is paired with a passive static browser viewer (an AI-assisted companion) for inspecting saved TXT reports locally without probing any network.

[Portfolio case study](https://davidlopes99.github.io/projetos/netaudit/) · [Passive report viewer](https://davidlopes99.github.io/NetAudit/) · [Design & scope notes](DESIGN.md) · [GitHub Actions](https://github.com/Davidlopes99/NetAudit/actions)

[![Passive NetAudit report viewer showing the fictional Web subnet and its summary](screenshots/viewer-desktop.png)](https://davidlopes99.github.io/NetAudit/)

## Run the original Python CLI locally

Use Python 3.12 or later. The CLI uses the Python standard library. Clone the repository and run the commands from its root.

```sh
git clone https://github.com/Davidlopes99/NetAudit.git
cd NetAudit
python NetAudit.py --help
```

For a reproducible check, start a Python HTTP server in an empty folder using the first command. From the repository root in a second terminal, use the second command. The service is bound to loopback and the test covers one TCP port. Stop the server with Ctrl+C when finished.

```sh
python -m http.server 8765 --bind 127.0.0.1
python NetAudit.py 127.0.0.1 127.0.0.1 --portas 8765 --timeout 0.2 --output loopback.txt
```

[See the output from an actual, equivalent loopback test](screenshots/cli-loopback.png). That run used an OS-assigned port. Import the resulting TXT in the viewer to see the original CLI record alongside the computed dashboard.

## Interpret the report

| Field | Meaning |
| --- | --- |
| Responded | The host accepted or explicitly refused at least one TCP connection. |
| No response | No conclusive response was recorded for the tested ports. |
| Open ports | Observed accepted connections. Services are labeled by conventional port number. |
| Rule-based risk | A heuristic over open port numbers. Check the rule details and verify the context before drawing conclusions. |

The CLI checks an inclusive range of up to 1,024 IPv4 addresses. Its Portuguese UTF-8 report records the tested ports, timeout, host observations, rule reasons where available and totals. Collection is sequential. Runtime depends on the number of host/port pairs and their response times. The scope is TCP reachability. Service identity, product versions, UDP and vulnerabilities require separate evidence.

## Explore reports in the browser (AI-assisted passive companion)

The static viewer in `docs/` is an AI-assisted companion that ships with two explicitly fictional reports. It shows summary counts, listening-port observations, risk labels, response and risk filters, searchable host records, and a comparison of the examples. It accepts NetAudit TXT files up to 1 MiB and downloads the filtered host records as JSON. Dashboard totals always reflect the entire selected report.

Import and export happen strictly in the browser under a `connect-src 'none'` Content Security Policy, without uploads or a server-side service. The viewer performs no TCP probing and is not a network scanner. Keep real reports out of public commits and share them only with authorized recipients.

[View the dark-mode mobile capture](screenshots/viewer-mobile.png).

## Architecture and tests

- [NetAudit.py](NetAudit.py) validates arguments with `argparse` and `ipaddress`, checks TCP outcomes with `socket`, and writes the text report.
- [Report parser](docs/report.mjs) normalizes the TXT fields, checks consistency and computes aggregates. The vanilla JavaScript UI renders those data with semantic HTML and CSS.
- [GitHub Actions workflow](.github/workflows/checks.yml) runs the Python, JavaScript and Playwright checks before deploying the static viewer to GitHub Pages. Node.js and Playwright are development dependencies.

```sh
python -m unittest -v
npm ci
npm test
npx playwright install chromium
npm run test:browser
```

## Contributions

- **David Lopes** implemented the initial IPv4 range and TCP port observation workflow and expanded it to configurable arguments, report generation and rule-based categorization. [Initial implementation](https://github.com/Davidlopes99/NetAudit/commit/d9764eb) · [Expanded CLI](https://github.com/Davidlopes99/NetAudit/commit/c1f8fd1)
- **Lucas Levy** refactored the CLI and reporting, including connection outcome handling and the formatted summary underlying the current viewer. [CLI refactor](https://github.com/Davidlopes99/NetAudit/commit/bfca345)
- **AI-assisted portfolio update** added input safeguards to the existing CLI, the passive viewer, documentation, automated tests and Pages deployment.
