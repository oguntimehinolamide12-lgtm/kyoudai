"""Atlas: memory/repo graph view payloads for the UI.

``build_atlas`` turns an :class:`harnessd.ichi.IchiStore` (entries +
links + their entities) plus optional repo symbols into the plain
``{"nodes": [...], "edges": [...], "generated_ms": ...}`` payload the
UI renders.  Nothing is fabricated: every node/edge comes from data
already in a store or in the repo graphs passed in.

Node shapes (exact keys):

* memory: ``{"id", "label", "kind", "type": "memory"}``
  (label = entry text, whitespace-collapsed, truncated to 80 chars)
* entity: ``{"id": "entity:<name>", "label": name, "type": "entity"}``
* symbol: ``{"id", "label", "type": "symbol"}``

Edge shapes (exact keys): ``{"source", "target", "relation"}`` —
ichi links (``from``/``to``/``relation`` as stored) plus one
``mentions`` edge per entry/entity pair.

Nodes are sorted by id and edges by ``(source, target, relation)``;
both are deduped.  ``repo_graphs`` may be a ``symbol_graph`` result
(``{"symbols": [{"name", "kind", "file", "line"}]}``), an atlas-like
``{"nodes": [...]}``, a list of symbol dicts/strings, or nested
combinations of those; a call-graph ``{"edges": [{"caller",
"callee", ...}]}`` contributes its endpoints as symbol nodes.  Repo
edges are not emitted — per the Atlas contract, edges are ichi links
and entry->entity mentions only.

Stdlib only.
"""
import time

_LABEL_MAX = 80


def _label_for(text):
    label = " ".join(str(text or "").split())
    if len(label) > _LABEL_MAX:
        label = label[: _LABEL_MAX - 3] + "..."
    return label


def _store_entries(store):
    if store is None:
        return []
    list_entries = getattr(store, "list_entries", None)
    if callable(list_entries):
        return list(list_entries() or [])
    if isinstance(store, dict):
        return list(store.get("entries") or [])
    entries = getattr(store, "_entries", None)
    if entries is not None:
        return list(entries)
    if isinstance(store, (list, tuple)):
        return list(store)
    return []


def _store_links(store):
    if store is None:
        return []
    list_links = getattr(store, "list_links", None)
    if callable(list_links):
        return list(list_links() or [])
    if isinstance(store, dict):
        return list(store.get("links") or [])
    links = getattr(store, "_links", None)
    if links is not None:
        return list(links)
    links = getattr(store, "links", None)
    if callable(links):
        return list(links() or [])
    if isinstance(links, (list, tuple)):
        return list(links)
    return []


def _symbol_node(item):
    """Normalize one repo symbol-ish item to a symbol node, or None."""
    if isinstance(item, str):
        name = item.strip()
        if not name:
            return None
        return {"id": "symbol:" + name, "label": name, "type": "symbol"}
    if not isinstance(item, dict):
        return None

    node_id = str(item.get("id") or "").strip()
    label = str(item.get("label") or item.get("name") or "").strip()
    file = str(item.get("file") or "").strip()

    if not label and node_id:
        # Strip an existing "symbol:" prefix for a readable label.
        label = node_id.split(":", 1)[-1] if node_id.startswith("symbol:") else node_id
    if not label:
        return None
    if not node_id:
        node_id = "symbol:%s:%s" % (file, label) if file else "symbol:" + label
    return {"id": node_id, "label": label, "type": "symbol"}


def _collect_symbol_nodes(repo_graphs, out):
    """Walk *repo_graphs* (any accepted shape) adding symbol nodes."""
    if repo_graphs is None:
        return
    if isinstance(repo_graphs, str):
        node = _symbol_node(repo_graphs)
        if node is not None:
            out[node["id"]] = node
        return
    if isinstance(repo_graphs, (list, tuple)):
        for item in repo_graphs:
            _collect_symbol_nodes(item, out)
        return
    if not isinstance(repo_graphs, dict):
        return

    # Nested graph results, e.g. {"symbol_graph": {...}, ...}.
    handled_container = False
    for key in ("symbol_graph", "call_graph", "repo_graph", "graph"):
        value = repo_graphs.get(key)
        if isinstance(value, (dict, list, tuple)):
            handled_container = True
            _collect_symbol_nodes(value, out)

    symbols = repo_graphs.get("symbols")
    if isinstance(symbols, (list, tuple)):
        handled_container = True
        for item in symbols:
            node = _symbol_node(item)
            if node is not None:
                out[node["id"]] = node

    nodes = repo_graphs.get("nodes")
    if isinstance(nodes, (list, tuple)):
        handled_container = True
        for item in nodes:
            node = _symbol_node(item)
            if node is not None:
                out[node["id"]] = node

    # A call-graph {"edges": [{"caller", "callee", ...}]} contributes
    # its endpoints as symbol nodes (its edges are not Atlas edges).
    edges = repo_graphs.get("edges")
    if isinstance(edges, (list, tuple)):
        handled_container = True
        for edge in edges:
            if isinstance(edge, dict) and ("caller" in edge or "callee" in edge):
                edge_file = str(edge.get("file") or "").strip()
                for endpoint in (edge.get("caller"), edge.get("callee")):
                    if endpoint:
                        # Same id scheme as _symbol_node for a symbol
                        # with a file, so symbol/call graphs dedupe.
                        item = {"name": str(endpoint), "file": edge_file}
                        node = _symbol_node(item)
                        if node is not None:
                            out[node["id"]] = node

    if not handled_container:
        # A bare symbol dict, e.g. {"name": "foo", "file": "a.py"}.
        node = _symbol_node(repo_graphs)
        if node is not None:
            out[node["id"]] = node


def build_atlas(ichi_store, repo_graphs=None):
    """Build the Atlas graph payload from *ichi_store* (+ repo symbols).

    Returns ``{"nodes": [...], "edges": [...], "generated_ms": int}``
    with nodes sorted by id and edges sorted by
    ``(source, target, relation)``, both deduped.  An empty store
    (and no repo graphs) yields empty node/edge lists.
    """
    nodes = {}  # id -> node

    entries = []
    for entry in _store_entries(ichi_store):
        if not isinstance(entry, dict):
            continue
        entry_id = str(entry.get("id") or "").strip()
        if not entry_id or entry_id in nodes:
            continue
        entries.append(entry)
        nodes[entry_id] = {
            "id": entry_id,
            "label": _label_for(entry.get("text")),
            "kind": str(entry.get("kind") or "note"),
            "type": "memory",
            "tags": [str(t) for t in (entry.get("tags") or [])][:12],
            "text": str(entry.get("text") or "")[:240],
            "source": str(entry.get("source") or ""),
        }

    edge_keys = set()

    def add_edge(source, target, relation):
        key = (source, target, relation)
        if key not in edge_keys:
            edge_keys.add(key)

    entity_names = []
    seen_entities = set()
    for entry in entries:
        entry_id = str(entry.get("id"))
        for entity in entry.get("entities") or []:
            name = str(entity).strip()
            if not name:
                continue
            entity_id = "entity:" + name
            if entity_id not in seen_entities:
                seen_entities.add(entity_id)
                entity_names.append(name)
                nodes[entity_id] = {
                    "id": entity_id,
                    "label": name,
                    "type": "entity",
                }
            add_edge(entry_id, entity_id, "mentions")

    for link in _store_links(ichi_store):
        if not isinstance(link, dict):
            continue
        source = str(link.get("from") or link.get("source") or "")
        target = str(link.get("to") or link.get("target") or "")
        relation = str(link.get("relation") or "")
        if source and target and relation:
            add_edge(source, target, relation)

    symbol_nodes = {}
    _collect_symbol_nodes(repo_graphs, symbol_nodes)
    for node_id, node in symbol_nodes.items():
        # Never shadow a memory/entity node with a symbol of same id.
        nodes.setdefault(node_id, node)

    edges = [
        {"source": source, "target": target, "relation": relation}
        for source, target, relation in sorted(edge_keys)
    ]
    return {
        "nodes": [nodes[node_id] for node_id in sorted(nodes)],
        "edges": edges,
        "generated_ms": int(time.time() * 1000),
    }


def atlas_summary(atlas):
    """``{"nodes": n, "edges": m, "by_type": {type: count}}`` for *atlas*."""
    nodes = []
    edges = []
    if isinstance(atlas, dict):
        nodes = atlas.get("nodes") or []
        edges = atlas.get("edges") or []
    by_type = {}
    for node in nodes:
        if isinstance(node, dict):
            node_type = str(node.get("type") or "")
            if node_type:
                by_type[node_type] = by_type.get(node_type, 0) + 1
    return {
        "nodes": len(nodes),
        "edges": len(edges),
        "by_type": {key: by_type[key] for key in sorted(by_type)},
    }
