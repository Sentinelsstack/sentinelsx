"""Attack-surface topology graph for SentinelsX (Phase 5).

Builds a small node/edge graph from combined engagement data (a scan result,
optional traceroute hops, recon inventory and findings) and renders it as
**mermaid** (embedded in the HTML report) or **graphviz DOT** text.

Input is tolerant - any subset of these keys is accepted:

* ``target`` / ``scan``: ``{"host": [{"address", "ports": [{"port", "state",
  "service", "banner"}]}]}`` (``ScanResult.as_dict()`` shape or raw)
* ``traceroute``: ``{"hops": [{"hop", "address"}]}`` or a list of hop dicts
* ``recon``: ``{"subdomains": [...], "technologies": {"technologies": [...]}}``
  or bare ``subdomains`` / ``technologies`` keys
* ``findings``: ``[{"target"/"host", "port", "title", "severity"}]``

Only ``open``/``unfiltered`` ports become service nodes - closed ports would
swamp the picture.
"""

from __future__ import annotations

from typing import Any

#: Ports that count as part of the attack surface graph.
_OPEN_STATES = ("open", "unfiltered")

_SEVERITY_COLOURS = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#22c55e",
    "info": "#64748b",
}


def build_topology(data: dict[str, Any]) -> dict[str, Any]:
    """Normalise engagement *data* into a ``{"nodes", "edges"}`` graph.

    Nodes carry ``{"id", "label", "kind", "severity"}``; edges carry
    ``{"src", "dst", "label"}``. Kinds: ``target/host/service/traceroute/
    subdomain/technology/finding``.
    """
    data = data if isinstance(data, dict) else {}
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen: set[str] = set()

    def node(node_id: str, label: str, kind: str, **extra: Any) -> str:
        if node_id in seen:
            return node_id
        seen.add(node_id)
        entry = {"id": node_id, "label": label, "kind": kind, **extra}
        nodes.append(entry)
        return node_id

    def edge(src: str, dst: str, label: str = "") -> None:
        edges.append({"src": src, "dst": dst, "label": label})

    root = str(data.get("target") or "")
    scan_raw = data.get("scan")
    scan: dict[str, Any] = scan_raw if isinstance(scan_raw, dict) else data
    root_id = "root"
    if root:
        node(root_id, root, "target")

    # -- hosts / services -------------------------------------------------
    hosts_list = scan.get("hosts") or []
    if not hosts_list and scan.get("ports"):
        # raw-shape scan ({"target", "ports": [...]}): ports belong to the target
        hosts_list = [{"address": root, "ports": scan["ports"]}]
    for host in hosts_list:
        if not isinstance(host, dict):
            continue
        address = str(host.get("address") or "").strip()
        if not address:
            continue
        host_id = node(f"host:{address}", address, "host")
        if root and address != root and root_id in seen and not edge_exists(edges, root_id, host_id):
            edge(root_id, host_id, "scanned")
        for port in host.get("ports") or []:
            if not isinstance(port, dict) or port.get("state") not in _OPEN_STATES:
                continue
            number = port.get("port")
            service = port.get("service") or "tcp"
            svc_id = node(
                f"svc:{address}:{number}", f"{number}/{service}", "service"
            )
            if not edge_exists(edges, host_id, svc_id):
                edge(host_id, svc_id, "open")

    # -- traceroute path ---------------------------------------------------
    hops = _as_hops(data.get("traceroute"))
    prev = root_id if root else None
    for hop in hops:
        addr = str(hop.get("address") or hop.get("ip") or "").strip()
        if not addr:
            continue
        hop_id = node(f"hop:{hop.get('hop', addr)}", addr, "traceroute")
        if prev and not edge_exists(edges, prev, hop_id):
            edge(prev, hop_id, "hop")
        prev = hop_id

    # -- recon inventory ---------------------------------------------------
    recon_raw = data.get("recon")
    recon: dict[str, Any] = recon_raw if isinstance(recon_raw, dict) else data
    domain_id = root_id
    for sub in recon.get("subdomains") or []:
        sub = str(sub).strip()
        if not sub:
            continue
        sub_id = node(f"sub:{sub}", sub, "subdomain")
        if domain_id and not edge_exists(edges, domain_id, sub_id):
            edge(domain_id, sub_id, "dns")
    tech_raw = recon.get("technologies")
    tech: dict[str, Any] = tech_raw if isinstance(tech_raw, dict) else {}
    tech_list = tech.get("technologies") or (tech_raw if isinstance(tech_raw, list) else [])
    tech_list = [t for t in tech_list if isinstance(t, dict)]
    if tech.get("url") and root:
        tech_id = node(f"url:{tech['url']}", str(tech["url"]), "host")
        if root_id in seen and not edge_exists(edges, root_id, tech_id):
            edge(root_id, tech_id, "http")
    for item in tech_list:
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        tech_node = node(f"tech:{name}", name, "technology")
        tech_anchor = f"url:{tech.get('url') or root}"
        if tech_anchor in seen or root_id in seen:
            anchor = tech_anchor if tech_anchor in seen else root_id
            if not edge_exists(edges, anchor, tech_node):
                edge(anchor, tech_node, "runs")

    # -- findings ------------------------------------------------------------
    for finding in data.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        title = str(finding.get("title") or finding.get("name") or "").strip()
        if not title:
            continue
        severity = str(finding.get("severity") or "info").lower()
        host = str(finding.get("host") or finding.get("target") or "")
        port = finding.get("port")
        label = title if len(title) <= 48 else f"{title[:45]}..."
        node_id = node(f"finding:{title}|{host}|{port}", label, "finding", severity=severity)
        if host:
            anchor_id: str | None
            if f"host:{host}" in seen:
                anchor_id = f"host:{host}"
            elif port is not None and f"svc:{host}:{port}" in seen:
                anchor_id = f"svc:{host}:{port}"
            else:
                anchor_id = root_id if root else None
            if anchor_id and not edge_exists(edges, anchor_id, node_id):
                edge(anchor_id, node_id, "finding")

    return {"nodes": nodes, "edges": edges}


def edge_exists(edges: list[dict[str, Any]], src: str, dst: str) -> bool:
    """True when an edge *src* -> *dst* is already in *edges*."""
    return any(e["src"] == src and e["dst"] == dst for e in edges)


def _as_hops(value: Any) -> list[dict[str, Any]]:
    """Accept ``{"hops": [...]}``, a bare list, or nothing."""
    if isinstance(value, dict):
        value = value.get("hops")
    if isinstance(value, list):
        return [h for h in value if isinstance(h, dict)]
    return []


def _clean(label: str) -> str:
    """Escape characters that break mermaid/DOT labels."""
    for ch in ('"', "'", "[", "]", "{", "}", "(", ")", "|", "<", ">", "\\", ";", "`"):
        label = label.replace(ch, " ")
    return " ".join(label.split()).strip() or "?"


def to_mermaid(graph: dict[str, Any]) -> str:
    """Render the graph as a mermaid ``graph TD`` block."""
    lines = ["graph TD"]
    for i, n in enumerate(graph.get("nodes", [])):
        nid = f"n{i}"
        label = _clean(str(n.get("label", "")))
        if n.get("kind") == "finding":
            lines.append(f'  {nid}["{label}"]:::{n.get("severity", "info")}')
        else:
            lines.append(f'  {nid}["{label}"]')
    for e in graph.get("edges", []):
        src, dst = _index_of(graph, e["src"]), _index_of(graph, e["dst"])
        label = _clean(str(e.get("label", "")))
        arrow = f'  {src} -->|"{label}"| {dst}' if label else f"  {src} --> {dst}"
        lines.append(arrow)
    # severity class definitions for findings
    lines.append("  classDef critical fill:#ef4444,color:#fff")
    lines.append("  classDef high fill:#f97316,color:#fff")
    lines.append("  classDef medium fill:#eab308,color:#fff")
    lines.append("  classDef low fill:#22c55e,color:#fff")
    lines.append("  classDef info fill:#64748b,color:#fff")
    return "\n".join(lines)


def to_dot(graph: dict[str, Any]) -> str:
    """Render the graph as a graphviz DOT digraph."""
    lines = ["digraph topology {", '  rankdir="LR";', '  node [shape=box, style=rounded];']
    for i, n in enumerate(graph.get("nodes", [])):
        label = _clean(str(n.get("label", "")))
        colour = ""
        if n.get("kind") == "finding":
            colour = f', fillcolor="{_SEVERITY_COLOURS.get(n.get("severity", "info"), "#64748b")}", fontcolor="white"'
            lines.append(f'  n{i} [label="{label}", style="rounded,filled"{colour}]')
        else:
            kind = _clean(str(n.get("kind", "")))
            lines.append(f'  n{i} [label="{label}\\n{kind}"]')
    for e in graph.get("edges", []):
        src, dst = _index_of(graph, e["src"]), _index_of(graph, e["dst"])
        label = _clean(str(e.get("label", "")))
        lines.append(f'  {src} -> {dst} [label="{label}"];')
    lines.append("}")
    return "\n".join(lines)


def _index_of(graph: dict[str, Any], node_id: str) -> str:
    """Node id -> mermaid/DOT id (``n<index>``); unknown ids become ``nx``."""
    for i, n in enumerate(graph.get("nodes", [])):
        if n.get("id") == node_id:
            return f"n{i}"
    return "nx"


__all__ = ["build_topology", "to_dot", "to_mermaid"]
