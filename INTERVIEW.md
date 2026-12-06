# NetAudit interview notes

## A short explanation

“I built the initial Python CLI to observe which TCP ports accept connections across an authorized IPv4 range. The report captures the input scope, timeouts and the observations per host. I expanded the command-line options and reporting. Lucas Levy then refactored the collector and report. The AI-assisted portfolio update added a passive browser viewer and regression coverage, so I can use a saved report to explain the workflow without probing a network during an interview.”

## Questions to practice

- **How does a host show as responding even if all ports appear closed?** An explicit TCP refusal is an observable response. A timeout is inconclusive, and several network conditions can look the same from the client.
- **Can you identify a service or a vulnerability from an open port?** Port mappings suggest conventional labels. A successful connection demonstrates reachability at collection time. Service identity and vulnerabilities need independent evidence.
- **Why restrict the address range before creating a list?** The number of hosts is the difference between two IPv4 integers plus one. Checking that value first bounds memory allocation. The sequential collector can attempt up to one connection per host and tested port, and each connection can wait up to the configured timeout.
- **How does the viewer keep an imported file local?** It reads the selected file through the browser File API, validates the range, port records and summary, and renders strings as text. The viewer's content security policy blocks script-driven network connections. Export creates a local JSON download.
- **What can you show from your work and the modernization?** Open the original commits linked in the README, run the controlled loopback example, and trace a host record from the CLI through the parser to the report summary. Distinguish the original CLI work, Lucas's refactor and the AI-assisted viewer and tests.

## Practice exercise

Run the loopback example with the listener up and then with it stopped. Explain why a refusal can still mean “Responded.” Import the first report, select its host and compare the displayed open port with the text file. Change one summary count in a copy of that report and explain why the viewer rejects it. Finally, filter a fictional report and inspect the exported JSON to identify what the filter changes.
