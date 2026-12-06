export const MAX_BYTES = 1024 * 1024;
const statuses = new Map([["Ativo", "Responded"], ["Inativo ou sem resposta", "No response"]]);
const risks = new Map([["Alto", "High"], ["Médio", "Medium"], ["Baixo", "Low"], ["Indefinido", "Undefined"]]);

function readField(text, label) {
  const line = text.split("\n").find((value) => value.startsWith(label + ": "));
  if (!line) throw new Error("Missing field: " + label);
  return line.slice(label.length + 2).trim();
}

function ipv4Number(address) {
  const parts = address.split(".");
  if (parts.length !== 4 || parts.some((part) => !/^(0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255)) {
    throw new Error("Invalid IPv4 address.");
  }
  return parts.reduce((number, part) => number * 256 + Number(part), 0);
}

export function summarize(hosts) {
  const totals = { hosts: hosts.length, responded: 0, open: 0 };
  const risk = { High: 0, Medium: 0, Low: 0, Undefined: 0 };
  const ports = new Map();
  for (const host of hosts) {
    if (host.status === "Responded") totals.responded++;
    if (host.risk) risk[host.risk]++;
    totals.open += host.ports.length;
    for (const { port } of host.ports) ports.set(port, (ports.get(port) ?? 0) + 1);
  }
  return { ...totals, risk, ports };
}

export function parseReport(source) {
  if (new TextEncoder().encode(source).length > MAX_BYTES) throw new Error("File exceeds 1 MiB.");
  const text = source.replace(/^\uFEFF/, "").replaceAll("\r\n", "\n");
  if (!text.includes("\nRELATÓRIO DE AUDITORIA DE REDE\n")) throw new Error("Choose a NetAudit text report.");
  const boundary = text.indexOf("\nRESUMO DA AUDITORIA\n");
  if (boundary < 0) throw new Error("Missing report summary.");
  const blocks = text.slice(0, boundary).split(/^Host: /m);
  const header = blocks.shift();
  const [start, end, ...extra] = readField(header, "Faixa analisada").split(" até ");
  const count = Number(readField(header, "Quantidade de hosts"));
  if (!end || extra.length || !Number.isInteger(count) || count < 1 || count > 1024 || blocks.length !== count) {
    throw new Error("Invalid host count or address range.");
  }
  const first = ipv4Number(start);
  if (ipv4Number(end) - first + 1 !== count) throw new Error("Address range and host count disagree.");
  const timeout = Number(readField(header, "Timeout utilizado").split(" ")[0]);
  if (!Number.isFinite(timeout) || timeout <= 0) throw new Error("Invalid timeout.");
  const tested = readField(header, "Portas testadas").split(",").map((port) => Number(port.trim()));
  const testedSet = new Set(tested);
  if (testedSet.size !== tested.length || tested.some((port) => !Number.isInteger(port) || port < 1 || port > 65535)) {
    throw new Error("Invalid tested ports.");
  }
  const hosts = blocks.map((block, index) => {
    const address = block.split("\n", 1)[0].trim();
    if (ipv4Number(address) !== first + index) throw new Error("Host order does not match the IPv4 range.");
    const status = statuses.get(readField(block, "Status"));
    if (!status) throw new Error("Unknown host status.");
    const risk = status === "Responded" ? risks.get(readField(block, "Risco")) : null;
    if (status === "Responded" && !risk) throw new Error("Unknown risk label.");
    const ports = Array.from(block.matchAll(/^ +([0-9]+)\/tcp +([^\n]+)$/gm),
      ([, port, label]) => ({ port: Number(port), label: label.trim() }));
    const reasons = Array.from(block.matchAll(/^  - ([^\n]+)$/gm), ([, reason]) => reason.trim());
    if ((status === "No response" && (ports.length || reasons.length)) ||
        ports.some(({ port }) => !testedSet.has(port)) ||
        new Set(ports.map(({ port }) => port)).size !== ports.length) {
      throw new Error("Inconsistent open-port records.");
    }
    return { address, status, risk, ports, reasons };
  });
  const totals = summarize(hosts);
  const expected = {
    "Hosts analisados": count, "Hosts ativos": totals.responded,
    "Hosts sem resposta": count - totals.responded, "Total de portas abertas": totals.open,
    "Hosts com risco alto": totals.risk.High, "Hosts com risco médio": totals.risk.Medium,
    "Hosts com risco baixo": totals.risk.Low, "Hosts com risco indefinido": totals.risk.Undefined
  };
  const footer = text.slice(boundary);
  for (const [label, value] of Object.entries(expected)) {
    if (readField(footer, label) !== String(value)) throw new Error("Summary disagrees with host records: " + label);
  }
  return { start, end, timeout, tested, hosts };
}

export function selectHosts(hosts, { query = "", status = "", risk = "" } = {}) {
  const term = query.trim().toLowerCase();
  return hosts.filter((host) => (!status || host.status === status) && (!risk || host.risk === risk) &&
    (!term || host.address.includes(term) || host.ports.some(({ port, label }) =>
      String(port).includes(term) || label.toLowerCase().includes(term))));
}
