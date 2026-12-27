"""Schema-adaptive BigQuery SQL builder and INFORMATION_SCHEMA table discovery."""

from __future__ import annotations

import logging
import re

from .cache import TTLCache
from .config import COLUMN_SEGMENT_RE, valid_dataset, valid_project, valid_table

LOG = logging.getLogger("usage_caps_api.schema")

SHARD_RE = re.compile(r"^(.+)_(\d{8})\Z")
SEGMENT_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\[(\d{1,3})\])?\Z")
FILTER_PROJECT_RE = re.compile(r"^[a-z0-9.:\-]+\Z")
TYPE_ALIASES = {"INTEGER": "INT64", "FLOAT": "FLOAT64", "BOOLEAN": "BOOL", "RECORD": "STRUCT"}
TABLES_TTL = 120
SCHEMA_TTL = 300


def norm_type(field_type: str | None) -> str:
    ft = (field_type or "").upper()
    return TYPE_ALIASES.get(ft, ft)


def quote_ident(name: str) -> str:
    if not COLUMN_SEGMENT_RE.match(name or ""):
        raise ValueError("invalid SQL identifier")
    return "`%s`" % name


def table_ref(project: str, dataset: str, table: str) -> str:
    if not valid_project(project) or not valid_dataset(dataset):
        raise ValueError("invalid table reference")
    if table.endswith("_*"):
        if not valid_table(table[:-2]):
            raise ValueError("invalid table reference")
    elif not valid_table(table):
        raise ValueError("invalid table reference")
    return "`%s.%s.%s`" % (project, dataset, table)


class Node:
    __slots__ = ("name", "type", "mode", "children")

    def __init__(self, name: str, ftype: str, mode: str, children=None):
        self.name = name
        self.type = norm_type(ftype)
        self.mode = (mode or "NULLABLE").upper()
        self.children = children or {}


class _DictField:
    def __init__(self, d: dict):
        self.name = d.get("name")
        self.field_type = d.get("type", "STRING")
        self.mode = d.get("mode", "NULLABLE")
        self.fields = [_DictField(x) for x in d.get("fields", [])]


class TableSchema:
    """Case-insensitive lookup tree over a BigQuery table schema."""

    def __init__(self, fields, partition_field: str | None = None, ingestion_partitioned: bool = False):
        self.tree = self._build(fields)
        self.partition_field = partition_field
        self.ingestion_partitioned = ingestion_partitioned

    @classmethod
    def from_dicts(cls, fields: list[dict], **kwargs) -> "TableSchema":
        return cls([_DictField(f) for f in fields], **kwargs)

    def _build(self, fields) -> dict[str, Node]:
        tree: dict[str, Node] = {}
        for field in fields or []:
            name = field.name
            if not COLUMN_SEGMENT_RE.match(name or ""):
                continue
            children = self._build(getattr(field, "fields", None) or [])
            tree[name.lower()] = Node(name, field.field_type, field.mode, children)
        return tree

    def node(self, path: str) -> Node | None:
        cur = self.tree
        node = None
        for part in path.split("."):
            node = cur.get(part.lower())
            if node is None:
                return None
            cur = node.children
        return node

    def has(self, path: str) -> bool:
        return self.node(path) is not None

    def first_timestamp(self) -> str | None:
        for node in self.tree.values():
            if node.type == "TIMESTAMP" and node.mode != "REPEATED":
                return node.name
        return None


def _parse_candidate(candidate: str):
    segs = []
    for raw in candidate.split("."):
        m = SEGMENT_RE.match(raw)
        if not m:
            return None
        segs.append((m.group(1), int(m.group(2)) if m.group(2) is not None else None))
    return segs


def _json_path(parts) -> str | None:
    path = "$"
    for name, idx in parts:
        if not COLUMN_SEGMENT_RE.match(name):
            return None
        path += "." + name
        if idx is not None:
            path += "[%d]" % idx
    return path


def build_expr(alias: str, schema: TableSchema | None, candidate: str):
    """Returns (sql, type) for one candidate path, or None if missing in schema."""
    if schema is None or not COLUMN_SEGMENT_RE.match(alias or ""):
        return None
    segs = _parse_candidate(candidate)
    if not segs:
        return None
    children = schema.tree
    resolved = []
    for i, (name, idx) in enumerate(segs):
        node = children.get(name.lower())
        if node is None:
            return None
        resolved.append((node.name, idx, node))
        is_last = i == len(segs) - 1
        if node.type == "JSON" or (node.type == "STRING" and not is_last):
            rest = segs[i + 1:]
            base = "%s.%s" % (alias, ".".join(quote_ident(n) for n, _, _ in resolved))
            if not rest:
                return ("JSON_VALUE(%s)" % base if node.type == "JSON" else base), "STRING"
            path = _json_path(rest)
            if path is None:
                return None
            return "JSON_VALUE(%s, '%s')" % (base, path), "STRING"
        if not is_last:
            if node.type != "STRUCT":
                return None
            children = node.children
    leaf = resolved[-1][2]
    if leaf.type == "STRUCT":
        return None
    repeated = any(n.mode == "REPEATED" or ix is not None for _, ix, n in resolved)
    if not repeated:
        return "%s.%s" % (alias, ".".join(quote_ident(n) for n, _, _ in resolved)), leaf.type
    root_name, root_ix, root_nd = resolved[0]
    root_sel = "[%d]" % (root_ix if root_ix is not None else 0) if (root_ix is not None or root_nd.mode == "REPEATED") else ""
    inner = [(n, 0 if (ix is None and nd.mode == "REPEATED") else ix) for n, ix, nd in resolved[1:]]
    path = "$" + root_sel + "".join((".%s%s" % (n, "[%d]" % ix if ix is not None else "")) for n, ix in inner)
    return "JSON_VALUE(TO_JSON_STRING(%s.%s), '%s')" % (alias, quote_ident(root_name), path), "STRING"


def expr(alias: str, schema: TableSchema | None, *candidates: str, cast: str | None = None) -> str | None:
    """First candidate path present in schema, safely cast to the target BigQuery type."""
    for cand in candidates:
        built = build_expr(alias, schema, cand)
        if built is None:
            continue
        sql, actual = built
        if not cast or actual == cast:
            return sql
        if cast in ("INT64", "FLOAT64", "BOOL", "TIMESTAMP", "DATE"):
            return "SAFE_CAST(%s AS %s)" % (sql, cast)
        return "CAST(%s AS %s)" % (sql, cast)
    return None


def project_filter_sql(schema: TableSchema | None, projects: list[str] | tuple[str, ...] | None,
                       alias: str = "t", *, exclude_projects: list[str] | tuple[str, ...] | None = None) -> str:
    """Filters a central audit dataset table to allowed (and/or non-excluded) workspace projects using logName."""
    if schema is None:
        return ""
    lname = expr(alias, schema, "logName", cast="STRING")
    if not lname:
        return ""
    parts = []
    clean = sorted({p.lower() for p in (projects or ()) if isinstance(p, str) and FILTER_PROJECT_RE.match(p.lower())})
    if clean:
        quoted = ", ".join("'%s'" % p for p in clean)
        parts.append("REGEXP_EXTRACT(%s, r'^projects/([^/]+)/') IN (%s)" % (lname, quoted))
    excl = sorted({p.lower() for p in (exclude_projects or ()) if isinstance(p, str) and FILTER_PROJECT_RE.match(p.lower())})
    if excl:
        quoted = ", ".join("'%s'" % p for p in excl)
        parts.append("IFNULL(REGEXP_EXTRACT(%s, r'^projects/([^/]+)/'), '') NOT IN (%s)" % (lname, quoted))
    return " AND ".join(parts)


def dedup_qualify_sql(schema: TableSchema | None, time_col: str, alias: str = "t") -> str:
    """Deduplicates repeated Cloud Logging sink exports in BigQuery by (insertId, timestamp[, logName]).

    Multiple sinks targeting the same BigQuery dataset write identical copies of each LogEntry.
    Rows with NULL or empty `insertId` are preserved untouched; schemas lacking an `insertId`
    column (e.g. minimal offline test tables) emit no QUALIFY clause."""
    if schema is None or not COLUMN_SEGMENT_RE.match(alias or ""):
        return ""
    ins = expr(alias, schema, "insertId", cast="STRING")
    if not ins:
        return ""
    ts_col = "%s.%s" % (alias, quote_ident(time_col))
    part = [ins, ts_col]
    lname = expr(alias, schema, "logName", cast="STRING")
    if lname:
        part.append(lname)
    recv = expr(alias, schema, "receiveTimestamp", cast="TIMESTAMP")
    order_col = recv or ts_col
    return ("QUALIFY %s IS NULL OR %s = '' OR ROW_NUMBER() OVER (PARTITION BY %s ORDER BY %s) = 1"
            % (ins, ins, ", ".join(part), order_col))


class TableSource:
    def __init__(self, project: str, dataset: str, table: str, schema: TableSchema,
                 *, sharded: bool = False, created=None, filter_projects=None, exclude_projects=None,
                 location: str | None = None, sample_table: str | None = None):
        self.project = project
        self.dataset = dataset
        self.table = table
        self.sample_table = sample_table or table
        self.schema = schema
        self.sharded = sharded
        self.created = created
        self.filter_projects = list(filter_projects) if filter_projects else None
        self.exclude_projects = list(exclude_projects) if exclude_projects else None
        self.location = location

    def each(self) -> list["TableSource"]:
        return [self]

    @property
    def label(self) -> str:
        return "bigquery:%s.%s.%s" % (self.project, self.dataset, self.table)

    def time_column(self) -> str:
        for cand in ("timestamp", "usage_start_time", "receiveTimestamp"):
            node = self.schema.node(cand)
            if node is not None and node.type == "TIMESTAMP":
                return node.name
        return self.schema.first_timestamp() or "timestamp"

    def _partition_filter_sql(self, time_col: str, start: str, end: str) -> str | None:
        """Partition pruning predicate for column-partitioned BigQuery tables (`partition_field`)."""
        pfield = getattr(self.schema, "partition_field", None)
        if not pfield or not COLUMN_SEGMENT_RE.match(pfield):
            return None
        pnode = self.schema.node(pfield)
        col_name = pnode.name if pnode is not None else pfield
        ptype = pnode.type if pnode is not None else "TIMESTAMP"
        pf = quote_ident(col_name)
        if ptype == "DATE":
            return (
                "((t.%s >= DATE_SUB(DATE(@%s), INTERVAL 1 DAY) "
                "AND t.%s <= DATE_ADD(DATE(@%s), INTERVAL 2 DAY)) OR t.%s IS NULL)"
                % (pf, start, pf, end, pf)
            )
        if ptype == "DATETIME":
            return (
                "((t.%s >= DATETIME_SUB(DATETIME(@%s), INTERVAL 1 DAY) "
                "AND t.%s < DATETIME_ADD(DATETIME(@%s), INTERVAL 3 DAY)) OR t.%s IS NULL)"
                % (pf, start, pf, end, pf)
            )
        if col_name.lower() == time_col.lower():
            return None
        return (
            "((t.%s >= TIMESTAMP_SUB(TIMESTAMP_TRUNC(@%s, DAY), INTERVAL 1 DAY) "
            "AND t.%s < TIMESTAMP_ADD(@%s, INTERVAL 3 DAY)) OR t.%s IS NULL)"
            % (pf, start, pf, end, pf)
        )

    def _projection_sql(self, columns: list[str] | tuple[str, ...] | None) -> str:
        if not columns:
            return "*"
        out: list[str] = []
        seen: set[str] = set()
        for col in columns:
            if not isinstance(col, str) or not COLUMN_SEGMENT_RE.match(col):
                continue
            node = self.schema.node(col)
            if node is None:
                continue
            key = node.name.lower()
            if key not in seen:
                seen.add(key)
                out.append("t.%s" % quote_ident(node.name))
        return ", ".join(out) if out else "*"

    def _select_sql(self, *, start: str = "start_ts", end: str = "end_ts",
                    sfx_start: str = "sfx_start", sfx_end: str = "sfx_end",
                    extra_where: str | list[str] | tuple[str, ...] | None = None,
                    columns: list[str] | tuple[str, ...] | None = None,
                    dedup: bool = True) -> str:
        ref = table_ref(self.project, self.dataset, self.table + "_*" if self.sharded else self.table)
        time_col = self.time_column()
        ts = quote_ident(time_col)
        clauses = ["t.%s >= @%s" % (ts, start), "t.%s < @%s" % (ts, end)]
        if self.sharded:
            clauses.append("_TABLE_SUFFIX BETWEEN @%s AND @%s" % (sfx_start, sfx_end))
        elif self.schema.ingestion_partitioned:
            clauses.append(
                "((_PARTITIONTIME >= TIMESTAMP_SUB(TIMESTAMP_TRUNC(@%s, DAY), INTERVAL 1 DAY) "
                "AND _PARTITIONTIME < TIMESTAMP_ADD(@%s, INTERVAL 3 DAY)) OR _PARTITIONTIME IS NULL)"
                % (start, end)
            )
        else:
            pcol_filt = self._partition_filter_sql(time_col, start, end)
            if pcol_filt:
                clauses.append(pcol_filt)
        pfilt = project_filter_sql(self.schema, self.filter_projects, alias="t",
                                   exclude_projects=self.exclude_projects)
        if pfilt:
            clauses.append(pfilt)
        if extra_where:
            extras = [extra_where] if isinstance(extra_where, str) else list(extra_where)
            for pred in extras:
                if isinstance(pred, str) and pred.strip():
                    clauses.append("(%s)" % pred.strip())
        qualify = dedup_qualify_sql(self.schema, time_col, alias="t") if dedup else ""
        q_clause = (" " + qualify) if qualify else ""
        proj = self._projection_sql(columns)
        return "SELECT %s FROM %s t WHERE %s%s" % (proj, ref, " AND ".join(clauses), q_clause)

    def cte(self, name: str, *, start: str = "start_ts", end: str = "end_ts",
            sfx_start: str = "sfx_start", sfx_end: str = "sfx_end",
            extra_where: str | list[str] | tuple[str, ...] | None = None,
            columns: list[str] | tuple[str, ...] | None = None,
            dedup: bool = True) -> str:
        return "%s AS (%s)" % (quote_ident(name), self._select_sql(
            start=start, end=end, sfx_start=sfx_start, sfx_end=sfx_end,
            extra_where=extra_where, columns=columns, dedup=dedup))


class MultiTableSource:
    """Combines equivalent tables across multiple workspace projects.

    Callers should iterate `each()` (or `by_location()`) so tables in different BigQuery locations
    (e.g. `US` and `asia-northeast3`) or with different Log Router inferred schemas are queried
    independently and merged rather than crashing a single cross-location `UNION ALL`."""

    def __init__(self, sources: list[TableSource]):
        self.sources = list(sources)
        self.project = sources[0].project
        self.dataset = sources[0].dataset
        self.table = sources[0].table
        self.schema = sources[0].schema
        self.sharded = any(s.sharded for s in sources)
        self.created = min((s.created for s in sources if s.created is not None), default=None)
        locs = {s.location for s in sources if s.location}
        self.location = next(iter(locs)) if len(locs) == 1 else None

    def each(self) -> list[TableSource]:
        return list(self.sources)

    def by_location(self) -> list[TableSource | "MultiTableSource"]:
        groups: dict[str, list[TableSource]] = {}
        for s in self.sources:
            key = (s.location or f"__unknown__:{s.project}:{s.dataset}").upper()
            groups.setdefault(key, []).append(s)
        return [g[0] if len(g) == 1 else MultiTableSource(g) for g in groups.values()]

    @property
    def label(self) -> str:
        return "bigquery:%s.%s (%d projects)" % (self.dataset, self.table, len(self.sources))

    def time_column(self) -> str:
        return self.sources[0].time_column()

    def cte(self, name: str, *, start: str = "start_ts", end: str = "end_ts",
            sfx_start: str = "sfx_start", sfx_end: str = "sfx_end",
            extra_where: str | list[str] | tuple[str, ...] | None = None,
            columns: list[str] | tuple[str, ...] | None = None,
            dedup: bool = True) -> str:
        if len(self.sources) == 1:
            return self.sources[0].cte(name, start=start, end=end, sfx_start=sfx_start, sfx_end=sfx_end,
                                       extra_where=extra_where, columns=columns, dedup=dedup)
        parts = []
        for src in self.sources:
            sel = src._select_sql(start=start, end=end, sfx_start=sfx_start, sfx_end=sfx_end,
                                  extra_where=extra_where, columns=columns, dedup=dedup)  # pylint: disable=protected-access
            parts.append("(%s)" % sel if "QUALIFY " in sel else sel)
        return "%s AS (%s)" % (quote_ident(name), "\nUNION ALL ".join(parts))


def _as_gcp_error(err: Exception):
    """Maps google-cloud-bigquery client exceptions (tables.get) to the classified GcpError used everywhere else."""
    from .gcp import GcpError, _classify_api_error
    if isinstance(err, GcpError):
        return err
    try:
        from google.api_core import exceptions as gexc  # type: ignore
        if isinstance(err, gexc.GoogleAPICallError):
            return _classify_api_error(err, "schema")
    except ImportError:  # pragma: no cover
        pass
    name = type(err).__name__
    if "RefreshError" in name or "DefaultCredentialsError" in name or "TransportError" in name:
        return GcpError("credentials", message=name)
    if "Timeout" in name:
        return GcpError("timeout", message=name)
    return GcpError("http", message=name)


class SchemaRegistry:
    """Discovers BigQuery tables and schemas with TTL caching."""

    def __init__(self, gcp):
        self.gcp = gcp
        self._cache = TTLCache(512)
        self._vertex_schema_refresh_at: dict = {}

    def clear(self):
        self._cache.clear()
        self._vertex_schema_refresh_at.clear()

    def list_tables(self, project: str, dataset: str, *, quota_project: str, max_bytes: int,
                    fresh: bool = False) -> dict:
        if not valid_project(project) or not valid_dataset(dataset):
            raise ValueError("invalid table reference")
        key = ("tables", project, dataset)
        def load():
            sql = ("SELECT table_name, creation_time FROM `%s.%s.INFORMATION_SCHEMA.TABLES`"
                   % (project, dataset))
            res = self.gcp.query(sql, {}, quota_project=quota_project, module="schema", max_bytes=max_bytes)
            out: dict = {}
            for row in sorted(res.rows, key=lambda r: str(r.get("table_name") or "")):
                tname = row.get("table_name")
                ctime = row.get("creation_time")
                if not tname:
                    continue
                m = SHARD_RE.match(tname)
                if m:
                    prefix, suffix = m.group(1), m.group(2)
                    cur = out.get(prefix)
                    if cur is None:
                        out[prefix] = {"sharded": True, "sample": tname, "latest_suffix": suffix, "created": ctime}
                    elif cur["sharded"]:
                        if suffix > cur["latest_suffix"]:
                            created = min(cur["created"], ctime) if (cur.get("created") and ctime) else ctime
                            out[prefix] = {"sharded": True, "sample": tname, "latest_suffix": suffix, "created": created}
                    # Plain partitioned tables always take precedence over legacy date-sharded tables (`*_YYYYMMDD`).
                else:
                    out[tname] = {"sharded": False, "sample": tname, "latest_suffix": "", "created": ctime}
            return out
        if fresh:
            val = load()
            self._cache.set(key, val, TABLES_TTL)
            return val
        val, _ = self._cache.get_or_compute(key, TABLES_TTL, load)
        return val

    def get_schema_and_location(self, project: str, dataset: str, table: str, *,
                                quota_project: str, fresh: bool = False) -> tuple[TableSchema, str | None]:
        table_ref(project, dataset, table)
        key = ("schema_loc", project, dataset, table)
        def load():
            client = self.gcp.bq_client(quota_project)
            try:
                tbl = client.get_table("%s.%s.%s" % (project, dataset, table))
            except Exception as err:  # pylint: disable=broad-except
                raise _as_gcp_error(err)
            tp = getattr(tbl, "time_partitioning", None)
            pfield = getattr(tp, "field", None) if tp else None
            ingestion = tp is not None and not pfield
            loc = getattr(tbl, "location", None)
            return TableSchema(tbl.schema, partition_field=pfield, ingestion_partitioned=ingestion), (
                str(loc) if isinstance(loc, str) and loc else None)
        if fresh:
            val = load()
            self._cache.set(key, val, SCHEMA_TTL)
            return val
        val, _ = self._cache.get_or_compute(key, SCHEMA_TTL, load)
        return val

    def get_schema(self, project: str, dataset: str, table: str, *, quota_project: str, fresh: bool = False) -> TableSchema:
        schema, _ = self.get_schema_and_location(project, dataset, table, quota_project=quota_project, fresh=fresh)
        return schema

    def resolve(self, project: str, dataset: str, prefix: str, *, quota_project: str,
                max_bytes: int, filter_projects=None, exclude_projects=None, fresh: bool = False) -> TableSource | None:
        tables = self.list_tables(project, dataset, quota_project=quota_project, max_bytes=max_bytes, fresh=fresh)
        hit = tables.get(prefix)
        if not hit:
            return None
        schema, loc = self.get_schema_and_location(project, dataset, hit["sample"], quota_project=quota_project,
                                                   fresh=fresh)
        return TableSource(project, dataset, prefix, schema, sharded=hit["sharded"],
                           created=hit.get("created"), filter_projects=filter_projects,
                           exclude_projects=exclude_projects, location=loc, sample_table=hit["sample"])
