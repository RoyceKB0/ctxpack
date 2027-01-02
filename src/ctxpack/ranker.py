"""BM25 + identifier subword + 1-hop dependency-graph context window filler (`ctxpack query`)."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

from ctxpack.data_compact import compact_structured_data, supports_data_compaction
from ctxpack.graph import DependencyGraph, build_dependency_graph, render_repo_map
from ctxpack.models import compute_window_budget, order_entries_for_kv_cache
from ctxpack.packer import BundleFormat, EntryMode, PackedEntry, PackResult, format_bundle
from ctxpack.redactor import redact_secrets
from ctxpack.scanner import ScanOptions, ScannedFile, scan_repository
from ctxpack.skeleton import skeletonize, supports_skeleton
from ctxpack.tokenizer import estimate_file_tokens, estimate_tokens

__all__ = [
    "RankedFileHit",
    "extract_subwords",
    "normalize_term",
    "pack_query_context",
    "query_repository",
    "rank_files_for_query",
    "render_relevance_leaderboard",
    "tokenize_query",
]

_RAW_IDENT_RE = re.compile(r"[A-Za-z0-9_]+")
_SUBWORD_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\d|_|$)|[A-Z]?[a-z]+|\d+")

# Matches declaration header lines across Python, TS/JS, Go, Rust, C#, Java, Kotlin, Swift, C/C++
_DECLARATION_LINE_RE = re.compile(
    r"^[ \t]*"
    r"(?:(?:"
    r"export[ \t]+(?:default[ \t]+)?(?:declare[ \t]+)?|"
    r"pub(?:\([^)]*\))?[ \t]+|"
    r"(?:public|private|protected|internal|abstract|sealed|partial|static|readonly|"
    r"final|override|virtual|extern|unsafe|async|const|inline|constexpr|open|data)[ \t]+"
    r")*)"
    r"(?P<kw>def|class|function|interface|type|struct|enum|fn|func|trait|record)\b"
    r"[ \t]*(?:\([^)]*\)[ \t]*)?"
    r"(?P<sym>[A-Za-z_$][A-Za-z0-9_$]*)?",
    re.MULTILINE,
)

_EXPORT_CONST_LINE_RE = re.compile(
    r"^[ \t]*export[ \t]+(?:default[ \t]+)?(?:const|let|var)[ \t]+(?P<sym>[A-Za-z_$][A-Za-z0-9_$]*)",
    re.MULTILINE,
)

_EXPORT_BRACE_LINE_RE = re.compile(
    r"^[ \t]*export[ \t]+(?:type[ \t]+)?\{(?P<body_syms>[^}\n]+)\}",
    re.MULTILINE,
)

_QUERY_STOPWORDS: frozenset[str] = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "been",
        "by",
        "did",
        "do",
        "does",
        "for",
        "from",
        "how",
        "in",
        "into",
        "is",
        "it",
        "its",
        "of",
        "on",
        "or",
        "that",
        "the",
        "their",
        "these",
        "this",
        "those",
        "to",
        "was",
        "were",
        "what",
        "when",
        "where",
        "which",
        "who",
        "why",
        "with",
    }
)

_PATH_MATCH_BOOST = 3.5
_SYMBOL_DECL_BOOST = 2.5
_GRAPH_NEIGHBOR_WEIGHT = 0.35
_PAGERANK_TIEBREAKER_WEIGHT = 0.05


@dataclass(slots=True, frozen=True)
class RankedFileHit:
    """BM25 + path/symbol + 1-hop dependency-graph relevance score for a ScannedFile."""

    rel_path: str
    language: str
    score: float
    bm25_score: float
    graph_boost: float
    matched_terms: tuple[str, ...]
    matched_symbols: tuple[str, ...]


@dataclass(slots=True)
class _QueryCandidate:
    hit: RankedFileHit
    rel_path: str
    language: str
    full_content: str
    full_tokens: int
    skel_content: str
    skel_tokens: int
    can_skeletonize: bool
    redaction_count: int
    hybrid_content: str = ""
    hybrid_tokens: int = 0
    can_hybridize: bool = False


def _strip_doubled_consonant(stem: str) -> str:
    if len(stem) >= 3 and stem[-1] == stem[-2] and stem[-1].isalpha() and stem[-1] not in "aeioulsz":
        return stem[:-1]
    return stem


def normalize_term(term: str) -> str:
    """Apply lightweight deterministic suffix normalization (`-s`, `-ing`, `-ed`, `-er`, silent `-e`)."""
    word = term.strip().lower()
    if len(word) < 4 or not word.isalpha():
        return word

    # 1. Plural suffix normalization (-ies, -es, -s)
    if len(word) >= 5 and word.endswith("ies"):
        word = word[:-3] + "y"
    elif len(word) >= 5 and word.endswith(("ches", "shes", "xes", "zes", "sses")):
        word = word[:-2]
    elif len(word) >= 4 and word.endswith("s") and not word.endswith(("ss", "us", "is", "as", "os")):
        word = word[:-1]

    # 2. Inflectional / agentive suffixes (-ing, -ed, -er)
    if len(word) >= 6 and word.endswith("ing"):
        word = _strip_doubled_consonant(word[:-3])
    elif len(word) >= 5 and word.endswith("ied"):
        word = word[:-3] + "y"
    elif len(word) >= 5 and word.endswith("ed") and not word.endswith("eed"):
        word = _strip_doubled_consonant(word[:-2])
    elif len(word) >= 6 and word.endswith("ier"):
        word = word[:-3] + "y"
    elif len(word) >= 6 and word.endswith("er") and not word.endswith("eer"):
        word = _strip_doubled_consonant(word[:-2])

    # 3. Trailing silent -e unification (so parse/parsed/parsing/parser -> pars, serve/server -> serv)
    if len(word) >= 5 and word.endswith("e") and not word.endswith(("ee", "ye", "oe")):
        word = word[:-1]

    return word


def extract_subwords(text: str, *, include_compounds: bool = True) -> list[str]:
    """Split text identifiers (camelCase, PascalCase, snake_case, digits) into lowercase subwords."""
    if not text:
        return []

    tokens: list[str] = []
    for raw_match in _RAW_IDENT_RE.finditer(text):
        ident = raw_match.group(0)
        parts = [p.lower() for p in _SUBWORD_RE.findall(ident) if p]
        if not parts:
            continue
        tokens.extend(parts)
        if include_compounds and len(parts) >= 2:
            compound = "".join(parts)
            if len(compound) <= 64:
                tokens.append(compound)
    return tokens


def tokenize_query(query: str) -> list[str]:
    """Tokenize a natural-language + code query into deduplicated subwords & compound identifiers.

    Example:
        `"json depth limit in HttpServer"` -> `["json", "depth", "limit", "http", "server", "httpserver"]`
    """
    raw_subwords = extract_subwords(query, include_compounds=True)
    if not raw_subwords:
        return []

    filtered: list[str] = []
    seen: set[str] = set()
    for tok in raw_subwords:
        if len(tok) < 2 and not tok.isdigit():
            continue
        if tok in _QUERY_STOPWORDS:
            continue
        if tok not in seen:
            seen.add(tok)
            filtered.append(tok)

    if filtered:
        return filtered

    # Fallback when query consisted solely of short/stopword tokens
    fallback: list[str] = []
    for tok in raw_subwords:
        if tok not in seen:
            seen.add(tok)
            fallback.append(tok)
    return fallback


def _extract_declared_symbols_with_stems(content: str) -> list[tuple[str, frozenset[str]]]:
    """Return `(symbol_name, header_stems)` pairs for symbol declaration lines in source content."""
    declarations: list[tuple[str, frozenset[str]]] = []

    for match in _DECLARATION_LINE_RE.finditer(content):
        sym = match.group("sym")
        line_end = content.find("\n", match.start())
        header_line = content[match.start() : len(content) if line_end == -1 else line_end]
        stems = frozenset(normalize_term(t) for t in extract_subwords(header_line))
        if stems:
            declarations.append((sym or match.group("kw"), stems))

    for match in _EXPORT_CONST_LINE_RE.finditer(content):
        sym = match.group("sym")
        line_end = content.find("\n", match.start())
        header_line = content[match.start() : len(content) if line_end == -1 else line_end]
        stems = frozenset(normalize_term(t) for t in extract_subwords(header_line))
        if stems:
            declarations.append((sym, stems))

    for match in _EXPORT_BRACE_LINE_RE.finditer(content):
        body = match.group("body_syms")
        for chunk in body.split(","):
            cleaned = chunk.strip()
            if not cleaned:
                continue
            if cleaned.startswith("type "):
                cleaned = cleaned[5:].strip()
            sym = re.split(r"\s+as\s+", cleaned, maxsplit=1)[0].strip()
            if sym:
                stems = frozenset(normalize_term(t) for t in extract_subwords(cleaned))
                if stems:
                    declarations.append((sym, stems))

    return declarations


def _dedupe_tuple(items: Iterable[str], *, limit: int = 16) -> tuple[str, ...]:
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
            if len(out) >= limit:
                break
    return tuple(out)


def rank_files_for_query(
    query: str,
    files: Sequence[ScannedFile],
    *,
    graph: DependencyGraph | None = None,
    k1: float = 1.5,
    b: float = 0.75,
) -> list[RankedFileHit]:
    """Score and rank every ScannedFile for `query` via Okapi BM25 + path/symbol boosts + 1-hop graph propagation."""
    if not files:
        return []
    if k1 < 0.0:
        raise ValueError("k1 must be non-negative")
    if not (0.0 <= b <= 1.0):
        raise ValueError("b must be within [0.0, 1.0]")

    dep_graph = graph if graph is not None else build_dependency_graph(files)
    query_terms = tokenize_query(query)

    # Map normalized stem -> ordered unique query terms producing that stem
    query_stem_order: list[str] = []
    terms_by_stem: dict[str, list[str]] = {}
    for qt in query_terms:
        st = normalize_term(qt)
        if st not in terms_by_stem:
            query_stem_order.append(st)
            terms_by_stem[st] = [qt]
        else:
            terms_by_stem[st].append(qt)

    num_docs = len(files)
    doc_tf_maps: list[Counter[str]] = []
    doc_lengths: list[int] = []
    doc_path_stems: list[frozenset[str]] = []
    doc_declarations: list[list[tuple[str, frozenset[str]]]] = []
    df_counts: Counter[str] = Counter()

    for f in files:
        path_tokens = extract_subwords(f.rel_path, include_compounds=True)
        body_tokens = extract_subwords(f.content, include_compounds=True)

        path_stem_set = frozenset(normalize_term(t) for t in path_tokens if t)
        all_stems = [normalize_term(t) for t in path_tokens] + [
            normalize_term(t) for t in body_tokens
        ]
        tf_counter = Counter(all_stems)

        for q_stem in query_stem_order:
            if tf_counter.get(q_stem, 0) > 0:
                df_counts[q_stem] += 1

        doc_tf_maps.append(tf_counter)
        doc_lengths.append(max(1, len(all_stems)))
        doc_path_stems.append(path_stem_set)
        doc_declarations.append(_extract_declared_symbols_with_stems(f.content))

    avg_doc_len = sum(doc_lengths) / max(1, num_docs)

    idf_by_stem: dict[str, float] = {}
    for q_stem in query_stem_order:
        df = df_counts.get(q_stem, 0)
        # Non-negative Lucene/BM25+ IDF so small 1-to-3 file repos still yield positive term weights
        idf_by_stem[q_stem] = math.log(1.0 + (num_docs - df + 0.5) / (df + 0.5))

    raw_bm25_by_path: dict[str, float] = {}
    lexical_by_path: dict[str, float] = {}
    matched_terms_by_path: dict[str, tuple[str, ...]] = {}
    matched_syms_by_path: dict[str, tuple[str, ...]] = {}

    for idx, f in enumerate(files):
        tf_map = doc_tf_maps[idx]
        d_len = doc_lengths[idx]
        p_stems = doc_path_stems[idx]
        decls = doc_declarations[idx]
        all_decl_stems: set[str] = set()
        for _sym_name, d_stems in decls:
            all_decl_stems.update(d_stems)

        bm25_acc = 0.0
        path_boost_acc = 0.0
        sym_boost_acc = 0.0
        hit_terms: list[str] = []

        norm_factor = k1 * (1.0 - b + b * (d_len / avg_doc_len))

        for q_stem in query_stem_order:
            tf = tf_map.get(q_stem, 0)
            if tf <= 0:
                continue

            idf = idf_by_stem[q_stem]
            term_bm25 = idf * ((tf * (k1 + 1.0)) / (tf + norm_factor))
            bm25_acc += term_bm25
            hit_terms.extend(terms_by_stem[q_stem])

            base_unit = max(term_bm25, idf)
            if q_stem in p_stems:
                path_boost_acc += _PATH_MATCH_BOOST * base_unit
            if q_stem in all_decl_stems:
                sym_boost_acc += _SYMBOL_DECL_BOOST * base_unit

        hit_symbols: list[str] = []
        if hit_terms and decls:
            matched_q_stems = {normalize_term(t) for t in hit_terms}
            for sym_name, d_stems in decls:
                if sym_name and (d_stems & matched_q_stems):
                    hit_symbols.append(sym_name)

        raw_bm25_by_path[f.rel_path] = bm25_acc
        lexical_by_path[f.rel_path] = bm25_acc + path_boost_acc + sym_boost_acc
        matched_terms_by_path[f.rel_path] = _dedupe_tuple(hit_terms)
        matched_syms_by_path[f.rel_path] = _dedupe_tuple(hit_symbols)

    max_pagerank = 0.0
    if dep_graph.nodes:
        max_pagerank = max((n.pagerank for n in dep_graph.nodes.values()), default=0.0)

    hits: list[RankedFileHit] = []
    for f in files:
        rel = f.rel_path
        direct_bm25 = raw_bm25_by_path[rel]
        direct_lexical = lexical_by_path[rel]

        # 1-hop dependency propagation:
        # Pulls types/helpers imported by top hits (`dependents_of(rel)` -> `importer` has high BM25)
        # AND direct callers/peers of top hits (`dependencies_of(rel)` -> `imported` has high BM25).
        neighbors = set(dep_graph.dependents_of(rel)) | set(dep_graph.dependencies_of(rel))
        neighbors.discard(rel)

        neighbor_bm25_sum = 0.0
        for nb_path in neighbors:
            nb_bm25 = raw_bm25_by_path.get(nb_path, 0.0)
            if nb_bm25 > 0.0:
                neighbor_bm25_sum += nb_bm25

        pr_tiebreaker = 0.0
        node = dep_graph.nodes.get(rel)
        if node is not None and max_pagerank > 0.0:
            pr_tiebreaker = (node.pagerank / max_pagerank) * _PAGERANK_TIEBREAKER_WEIGHT

        graph_boost = (_GRAPH_NEIGHBOR_WEIGHT * neighbor_bm25_sum) + pr_tiebreaker
        total_score = direct_lexical + graph_boost

        hits.append(
            RankedFileHit(
                rel_path=rel,
                language=f.language,
                score=round(total_score, 4),
                bm25_score=round(direct_bm25, 4),
                graph_boost=round(graph_boost, 4),
                matched_terms=matched_terms_by_path[rel],
                matched_symbols=matched_syms_by_path[rel],
            )
        )

    hits.sort(
        key=lambda h: (
            -h.score,
            -h.bm25_score,
            -h.graph_boost,
            h.rel_path,
        )
    )
    return hits


def render_relevance_leaderboard(
    query: str,
    hits: Sequence[RankedFileHit],
    *,
    max_items: int = 12,
) -> str:
    """Render a compact Markdown Relevance Leaderboard section for packed query bundles."""
    if max_items <= 0 or not hits:
        return ""

    clean_q = " ".join(query.strip().splitlines()).strip() or "<empty>"
    shown = [h for h in hits if h.bm25_score > 0.0 or h.graph_boost > _PAGERANK_TIEBREAKER_WEIGHT]
    if not shown:
        shown = list(hits[: min(5, max_items)])
    else:
        shown = shown[:max_items]

    lines: list[str] = [
        f"## Relevance Leaderboard (`{clean_q}`)",
        "",
    ]
    for rank_idx, hit in enumerate(shown, start=1):
        details: list[str] = [
            f"score={hit.score:.3f}",
            f"bm25={hit.bm25_score:.3f}",
            f"graph=+{hit.graph_boost:.3f}",
        ]
        if hit.matched_terms:
            details.append(f"terms: {', '.join(hit.matched_terms[:6])}")
        elif hit.graph_boost > _PAGERANK_TIEBREAKER_WEIGHT:
            details.append("1-hop graph neighbor")

        sym_suffix = ""
        if hit.matched_symbols:
            sym_list = ", ".join(f"`{s}`" for s in hit.matched_symbols[:4])
            sym_suffix = f" — symbols: {sym_list}"

        lines.append(f"{rank_idx}. `{hit.rel_path}` ({', '.join(details)}){sym_suffix}")

    return "\n".join(lines) + "\n"


def _wrapper_overhead_per_file(output_format: BundleFormat) -> int:
    if output_format == "json":
        return 30
    if output_format == "xml":
        return 18
    return 12


def _base_header_overhead(output_format: BundleFormat, total_files: int) -> int:
    base = 44 if output_format != "json" else 68
    return base + min(total_files, 15) * 6


def _to_packed_entry(cand: _QueryCandidate, mode: EntryMode) -> PackedEntry:
    if mode == "hybrid" and cand.can_hybridize:
        return PackedEntry(
            rel_path=cand.rel_path,
            language=cand.language,
            mode="hybrid",
            content=cand.hybrid_content,
            tokens=cand.hybrid_tokens,
            original_tokens=cand.full_tokens,
            priority=cand.hit.score,
            redaction_count=cand.redaction_count,
        )
    if mode == "skeleton" and cand.can_skeletonize:
        return PackedEntry(
            rel_path=cand.rel_path,
            language=cand.language,
            mode="skeleton",
            content=cand.skel_content,
            tokens=cand.skel_tokens,
            original_tokens=cand.full_tokens,
            priority=cand.hit.score,
            redaction_count=cand.redaction_count,
        )
    return PackedEntry(
        rel_path=cand.rel_path,
        language=cand.language,
        mode="full",
        content=cand.full_content,
        tokens=cand.full_tokens,
        original_tokens=cand.full_tokens,
        priority=cand.hit.score,
        redaction_count=cand.redaction_count,
    )


def _join_sections(*sections: str) -> str:
    non_empty = [s.strip("\n") for s in sections if s and s.strip()]
    if not non_empty:
        return ""
    return "\n\n".join(non_empty) + "\n"


def pack_query_context(
    query: str,
    files: Sequence[ScannedFile],
    *,
    root_name: str = "repository",
    budget: int = 64_000,
    auto_skeleton: bool = True,
    hybrid_monoliths: bool = False,
    kv_cache_order: bool = False,
    include_repo_map: bool = True,
    redact: bool = True,
    output_format: BundleFormat = "markdown",
) -> tuple[PackResult, list[RankedFileHit]]:
    """Rank repository files for `query` and fill `budget` with full top hits + skeletonized neighbors."""
    if isinstance(budget, bool) or budget <= 0:
        raise ValueError("Token budget must be a positive integer")
    if output_format not in ("markdown", "xml", "json"):
        raise ValueError(f"Unsupported output_format: {output_format!r}")

    dep_graph = build_dependency_graph(files) if files else DependencyGraph(nodes={}, edge_count=0)
    ranked_hits = rank_files_for_query(query, files, graph=dep_graph)
    file_by_path: dict[str, ScannedFile] = {f.rel_path: f for f in files}

    # Build Relevance Leaderboard and optional Architectural Repo Map scaled to budget
    # Keep combined navigation metadata <= ~25% of budget so >=75% goes to actual source files.
    max_lb_items = 12 if budget >= 1_600 else (5 if budget >= 700 else 2)
    leaderboard_text = render_relevance_leaderboard(query, ranked_hits, max_items=max_lb_items)
    if estimate_tokens(leaderboard_text, is_code=True) > int(budget * 0.18):
        leaderboard_text = render_relevance_leaderboard(query, ranked_hits, max_items=2)
        if estimate_tokens(leaderboard_text, is_code=True) > int(budget * 0.22):
            leaderboard_text = ""

    repo_map_only = ""
    if include_repo_map and files and budget >= 700:
        max_map_files = 30 if budget >= 2_500 else max(4, budget // 200)
        repo_map_only = render_repo_map(files, dep_graph, max_files=max_map_files)
        if estimate_tokens(repo_map_only, is_code=True) > int(budget * 0.18):
            repo_map_only = render_repo_map(files, dep_graph, max_files=4)
            if estimate_tokens(repo_map_only, is_code=True) > int(budget * 0.18):
                repo_map_only = ""

    combined_map_text = _join_sections(leaderboard_text, repo_map_only)

    redactions_by_kind: dict[str, int] = {}
    original_repo_tokens = 0
    candidates: list[_QueryCandidate] = []
    focal_paths: list[str] = []

    for hit in ranked_hits:
        sf = file_by_path[hit.rel_path]
        if hit.bm25_score > 0.0 and len(focal_paths) < 5:
            focal_paths.append(hit.rel_path)

        if redact:
            red = redact_secrets(sf.content, file_path=sf.rel_path)
            clean_text = red.text
            file_redactions = red.total_count
            for kind, cnt in red.counts_by_kind.items():
                redactions_by_kind[kind] = redactions_by_kind.get(kind, 0) + cnt
        else:
            clean_text = sf.content
            file_redactions = 0

        full_tok = estimate_file_tokens(sf.rel_path, clean_text, sf.language)
        original_repo_tokens += full_tok

        can_skel = False
        skel_text = clean_text
        skel_tok = full_tok

        if auto_skeleton:
            if supports_skeleton(sf.language):
                sk = skeletonize(clean_text, file_path=sf.rel_path, language=sf.language)
                if sk.supported and sk.skeleton_tokens < full_tok:
                    can_skel = True
                    skel_text = sk.content
                    skel_tok = sk.skeleton_tokens
            elif supports_data_compaction(sf.rel_path) or supports_data_compaction(sf.language):
                dc = compact_structured_data(
                    clean_text,
                    file_path=sf.rel_path,
                    language=sf.language,
                    redact=False,
                )
                if dc.supported and dc.compacted_tokens < full_tok:
                    can_skel = True
                    skel_text = dc.content
                    skel_tok = dc.compacted_tokens

        candidates.append(
            _QueryCandidate(
                hit=hit,
                rel_path=sf.rel_path,
                language=sf.language,
                full_content=clean_text,
                full_tokens=full_tok,
                skel_content=skel_text,
                skel_tokens=skel_tok,
                can_skeletonize=can_skel,
                redaction_count=file_redactions,
            )
        )

    per_file_wrap = _wrapper_overhead_per_file(output_format)
    map_cost = estimate_tokens(combined_map_text, is_code=True) if combined_map_text else 0
    header_cost = _base_header_overhead(output_format, len(candidates)) + map_cost
    usable_budget = max(0, budget - header_cost)

    selected_modes: dict[str, EntryMode] = {}
    monolith_threshold = max(350, int(usable_budget * 0.40))

    def _try_prepare_query_hybrid(cand: _QueryCandidate, cap_tok: int) -> bool:
        if cand.can_hybridize:
            return True
        from ctxpack.symbols import slice_file_symbols, supports_symbol_slicing

        if not supports_symbol_slicing(cand.language) or cap_tok < 40:
            return False
        hyb = slice_file_symbols(
            cand.full_content,
            query=query,
            hops=1,
            budget=cap_tok,
            language=cand.language,
            file_path=cand.rel_path,
            redact=False,
        )
        if hyb.total_symbol_count == 0 or hyb.hybrid_tokens >= cand.full_tokens:
            return False
        cand.can_hybridize = True
        cand.hybrid_content = hyb.content
        cand.hybrid_tokens = hyb.hybrid_tokens
        return True

    if not auto_skeleton and not hybrid_monoliths:
        used = 0
        for c in candidates:
            cost = c.full_tokens + per_file_wrap
            if used + cost <= usable_budget:
                selected_modes[c.rel_path] = "full"
                used += cost
    else:
        total_all_full = sum(c.full_tokens + per_file_wrap for c in candidates)
        if total_all_full <= usable_budget and not (
            hybrid_monoliths and any(c.full_tokens > monolith_threshold for c in candidates)
        ):
            for c in candidates:
                selected_modes[c.rel_path] = "full"
        else:
            # Phase 1: Reserve up to 62% of usable_budget for full-fidelity (or hybrid monolith)
            # top primary matches.
            primary_full_cap = max(1, int(usable_budget * 0.62))
            used = 0
            for idx, c in enumerate(candidates):
                if c.hit.bm25_score <= 0.0 and idx > 0:
                    break
                full_cost = c.full_tokens + per_file_wrap
                cap = usable_budget if idx == 0 else primary_full_cap

                if hybrid_monoliths and c.full_tokens > monolith_threshold:
                    hyb_cap = max(80, min(primary_full_cap, usable_budget - used) - per_file_wrap)
                    if _try_prepare_query_hybrid(c, hyb_cap):
                        hyb_cost = c.hybrid_tokens + per_file_wrap
                        if used + hyb_cost <= cap:
                            selected_modes[c.rel_path] = "hybrid"
                            used += hyb_cost
                            continue

                if used + full_cost <= cap:
                    selected_modes[c.rel_path] = "full"
                    used += full_cost
                elif hybrid_monoliths:
                    hyb_cap = max(80, min(cap, usable_budget) - used - per_file_wrap)
                    if _try_prepare_query_hybrid(c, hyb_cap):
                        hyb_cost = c.hybrid_tokens + per_file_wrap
                        if used + hyb_cost <= usable_budget:
                            selected_modes[c.rel_path] = "hybrid"
                            used += hyb_cost
                            continue
                    break
                else:
                    break

            # Phase 2: Fill remaining budget across supporting 1-hop graph neighbors and secondary
            # files using structural skeletons to maximize repository architectural coverage.
            if auto_skeleton:
                for c in candidates:
                    if c.rel_path in selected_modes:
                        continue
                    min_mode: EntryMode = "skeleton" if c.can_skeletonize else "full"
                    min_cost = (
                        c.skel_tokens if min_mode == "skeleton" else c.full_tokens
                    ) + per_file_wrap
                    if used + min_cost <= usable_budget:
                        selected_modes[c.rel_path] = min_mode
                        used += min_cost

            # Phase 3: Spend any remaining headroom upgrading skeletonized files -> full (or hybrid)
            # strictly in descending relevance order right up to usable_budget.
            for c in candidates:
                if selected_modes.get(c.rel_path) == "skeleton":
                    prefer_hybrid = hybrid_monoliths and c.full_tokens > monolith_threshold
                    if not prefer_hybrid:
                        delta = c.full_tokens - c.skel_tokens
                        if delta > 0 and used + delta <= usable_budget:
                            selected_modes[c.rel_path] = "full"
                            used += delta
                            continue
                    if hybrid_monoliths and c.hit.bm25_score > 0.0:
                        rem = usable_budget - used + c.skel_tokens
                        if _try_prepare_query_hybrid(c, rem):
                            hyb_delta = c.hybrid_tokens - c.skel_tokens
                            if used + hyb_delta <= usable_budget:
                                selected_modes[c.rel_path] = "hybrid"
                                used = max(0, used + hyb_delta)

    focal_set = frozenset(focal_paths)

    def _materialize_and_render(active_map_text: str) -> tuple[list[PackedEntry], list[str], str, int]:
        inc: list[PackedEntry] = []
        omit: list[str] = []
        for c in candidates:
            m = selected_modes.get(c.rel_path)
            if m is not None:
                inc.append(_to_packed_entry(c, m))
            else:
                omit.append(c.rel_path)
        if kv_cache_order and inc:
            inc = order_entries_for_kv_cache(inc, volatile_paths=focal_set)

        rend = format_bundle(
            root_name,
            inc,
            omit,
            output_format=output_format,
            budget=budget,
            redaction_count=sum(e.redaction_count for e in inc),
            redactions_by_kind=redactions_by_kind,
            repo_map=active_map_text,
        )
        toks = estimate_tokens(rend, is_code=True)
        return inc, omit, rend, toks

    entries, omitted, rendered, rendered_tokens = _materialize_and_render(combined_map_text)

    # Downward exact convergence guard: strictly enforce total_tokens <= budget.
    # Never drop the last remaining matched file before shedding optional map/leaderboard metadata.
    while rendered_tokens > budget:
        downgraded = False
        if (auto_skeleton or hybrid_monoliths) and selected_modes:
            for c in reversed(candidates):
                cur_m = selected_modes.get(c.rel_path)
                if (
                    cur_m == "full"
                    and hybrid_monoliths
                    and c.can_hybridize
                    and c.hybrid_tokens < c.full_tokens
                ):
                    selected_modes[c.rel_path] = "hybrid"
                    downgraded = True
                    break
                if cur_m == "hybrid" and hybrid_monoliths and c.hybrid_tokens > 140:
                    over = max(32, rendered_tokens - budget + 24)
                    tighter_cap = max(90, c.hybrid_tokens - over)
                    c.can_hybridize = False
                    prev_hyb_tok = c.hybrid_tokens
                    if _try_prepare_query_hybrid(c, tighter_cap) and c.hybrid_tokens < prev_hyb_tok:
                        downgraded = True
                        break
                    c.can_hybridize = True
                if cur_m in ("full", "hybrid") and c.can_skeletonize:
                    cur_tok = c.hybrid_tokens if cur_m == "hybrid" else c.full_tokens
                    if c.skel_tokens < cur_tok:
                        selected_modes[c.rel_path] = "skeleton"
                        downgraded = True
                        break

        if not downgraded:
            if len(selected_modes) > 1:
                for c in reversed(candidates):
                    if c.rel_path in selected_modes:
                        del selected_modes[c.rel_path]
                        break
            elif repo_map_only:
                repo_map_only = ""
                combined_map_text = _join_sections(leaderboard_text, repo_map_only)
            elif leaderboard_text:
                leaderboard_text = ""
                combined_map_text = ""
            elif selected_modes:
                for c in reversed(candidates):
                    if c.rel_path in selected_modes:
                        del selected_modes[c.rel_path]
                        break
            else:
                break

        entries, omitted, rendered, rendered_tokens = _materialize_and_render(combined_map_text)

    # Upward exact fill pass: if conservative wrapper estimates left room, upgrade or add next hits
    if candidates and rendered_tokens < budget:
        attempts = 0
        for c in candidates:
            if attempts >= 10 or rendered_tokens >= budget:
                break
            cur_mode = selected_modes.get(c.rel_path)
            if cur_mode == "skeleton":
                delta = c.full_tokens - c.skel_tokens
                if delta <= (budget - rendered_tokens) + per_file_wrap:
                    attempts += 1
                    selected_modes[c.rel_path] = "full"
                    cand_entries, cand_omit, cand_rend, cand_toks = _materialize_and_render(
                        combined_map_text
                    )
                    if cand_toks <= budget:
                        entries, omitted, rendered, rendered_tokens = (
                            cand_entries,
                            cand_omit,
                            cand_rend,
                            cand_toks,
                        )
                    else:
                        selected_modes[c.rel_path] = "skeleton"
            elif cur_mode is None:
                try_mode: EntryMode = (
                    "skeleton" if (auto_skeleton and c.can_skeletonize) else "full"
                )
                need = c.skel_tokens if try_mode == "skeleton" else c.full_tokens
                if need <= (budget - rendered_tokens):
                    attempts += 1
                    selected_modes[c.rel_path] = try_mode
                    cand_entries, cand_omit, cand_rend, cand_toks = _materialize_and_render(
                        combined_map_text
                    )
                    if cand_toks <= budget:
                        entries, omitted, rendered, rendered_tokens = (
                            cand_entries,
                            cand_omit,
                            cand_rend,
                            cand_toks,
                        )
                    else:
                        del selected_modes[c.rel_path]

    result = PackResult(
        root_name=root_name,
        entries=entries,
        omitted_files=omitted,
        total_tokens=rendered_tokens,
        content_tokens=sum(e.tokens for e in entries),
        original_repo_tokens=original_repo_tokens,
        budget=budget,
        redaction_count=sum(e.redaction_count for e in entries),
        redactions_by_kind=redactions_by_kind,
        output_format=output_format,
        rendered=rendered,
        repo_map=combined_map_text,
    )
    return result, ranked_hits


def query_repository(
    query: str,
    root: str | Path = ".",
    *,
    budget: int | None = None,
    model: str | None = None,
    window: str | int | None = None,
    auto_skeleton: bool = True,
    hybrid_monoliths: bool = False,
    kv_cache_order: bool = False,
    include_repo_map: bool = True,
    redact: bool = True,
    output_format: BundleFormat = "markdown",
    scan_options: ScanOptions | None = None,
) -> tuple[PackResult, list[RankedFileHit]]:
    """Scan `root` repository and pack a BM25 + graph-propagated context bundle for `query`."""
    if budget is not None:
        resolved_budget = budget
    elif model is not None or window is not None:
        resolved_budget = compute_window_budget(model=model, window=window)
    else:
        resolved_budget = 64_000

    target = Path(root).resolve()
    files = scan_repository(target, scan_options)
    root_name = target.name or str(target)
    return pack_query_context(
        query,
        files,
        root_name=root_name,
        budget=resolved_budget,
        auto_skeleton=auto_skeleton,
        hybrid_monoliths=hybrid_monoliths,
        kv_cache_order=kv_cache_order,
        include_repo_map=include_repo_map,
        redact=redact,
        output_format=output_format,
    )
