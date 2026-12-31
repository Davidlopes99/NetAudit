# NetAudit — Technical Design & Scope Notes

## Scope and semantics

NetAudit is a Python CLI designed to collect basic TCP reachability observations across an authorized IPv4 range and serialize them into a UTF-8 text report for manual review.

- **Responded vs. No response:** A host is classified as *Responded* when at least one tested TCP port either accepts a connection or returns an explicit TCP refusal (such as `ECONNREFUSED`). A timeout is recorded as *No response* because timeouts are inconclusive and can result from packet filtering, routing issues, or an offline host.
- **Conventional labels vs. service verification:** Port-to-service names and rule-based risk categories are static heuristics derived from conventional port numbers. An open TCP connection demonstrates reachability at collection time only; identifying running software, versions, UDP services, or vulnerabilities requires independent evidence.
- **Bounded IPv4 ranges:** The CLI computes the inclusive address count directly from integer IPv4 endpoints (`end - start + 1`) before instantiating any host list, capping runs at 1,024 addresses to bound memory usage and sequential connection runtime.

## Passive browser report viewer

The static web companion in `docs/` (published via GitHub Pages) was added later as an AI-assisted visualization tool for inspecting saved NetAudit TXT reports without running network scans:

- **Client-side only:** Selected files (up to 1 MiB) are read exclusively through the browser File API, parsed and consistency-checked in JavaScript (`docs/report.mjs`), and rendered via safe text nodes (preventing HTML/script injection).
- **Strict Content Security Policy:** `docs/index.html` enforces `default-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`, blocking script-driven network connections by design.
- **Local export:** Filtered host inventories are exported locally as JSON in the browser without uploading files to any server.

## Reproducible local verification

1. Start a temporary loopback listener (`python -m http.server 8765 --bind 127.0.0.1`) and run `python NetAudit.py 127.0.0.1 127.0.0.1 --portas 8765 --timeout 0.2 --output loopback.txt`.
2. Stop the listener and run the CLI again against the same port to observe how an explicit TCP refusal still classifies the host as *Responded* with zero open ports.
3. Import `loopback.txt` in the passive viewer (`docs/index.html`) to trace the raw CLI output into the parsed host record and summary metrics, and verify that tampering with summary totals triggers parser rejection.
