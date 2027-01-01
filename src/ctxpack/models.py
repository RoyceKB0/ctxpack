"""LLM context window profiles, token spec parser, fill-gauge telemetry, and KV-cache ordering."""

from __future__ import annotations

import math
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Literal

from ctxpack.packer import PackedEntry

RecommendedMode = Literal["full", "auto-skeleton", "skeleton", "multi-chunk"]

_TOKEN_SPEC_RE = re.compile(
    r"^(?P<num>[+-]?\d+(?:_\d+)*(?:\.\d+(?:_\d+)*)?)\s*(?P<unit>[A-Za-z]*)$"
)

_UNIT_MULTIPLIERS: dict[str, int] = {
    "": 1,
    "k": 1_000,
    "ki": 1_024,
    "kib": 1_024,
    "m": 1_000_000,
    "mi": 1_048_576,
    "mib": 1_048_576,
}

_TIER0_MANIFEST_NAMES: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "package.json",
        "cargo.toml",
        "go.mod",
        "setup.cfg",
        "setup.py",
        "composer.json",
        "gemfile",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "cmakelists.txt",
        "makefile",
        "gnumakefile",
        "dockerfile",
        "tsconfig.json",
        ".ctxpack.toml",
    }
)

_TIER0_DOC_NAMES: frozenset[str] = frozenset(
    {
        "readme.md",
        "readme.rst",
        "readme.txt",
        "readme",
        "architecture.md",
        "design.md",
        "contributing.md",
        "license",
        "license.md",
        "license.txt",
    }
)


@dataclass(slots=True, frozen=True)
class ModelWindowProfile:
    """Context window capacity and output reservation metadata for an LLM profile."""

    id: str
    provider: str
    display_name: str
    context_window: int
    default_output_reserve: int
    aliases: tuple[str, ...] = ()


@dataclass(slots=True, frozen=True)
class WindowFillReport:
    """Context window utilization telemetry and packing mode recommendation."""

    model_id: str
    context_window: int
    used_tokens: int
    reserved_output: int
    remaining_input_tokens: int
    fill_ratio: float
    fits: bool
    recommended_mode: Literal["full", "auto-skeleton", "skeleton", "multi-chunk"]


MODEL_PROFILES: tuple[ModelWindowProfile, ...] = (
    ModelWindowProfile(
        id="llama-3-8k",
        provider="Meta / Ollama",
        display_name="Llama 3 / Local 8K",
        context_window=8_192,
        default_output_reserve=2_048,
        aliases=("8k", "ollama-8k", "local-8k", "llama3-8k", "llama3:8b"),
    ),
    ModelWindowProfile(
        id="ollama-16k",
        provider="Ollama",
        display_name="Ollama / Local 16K",
        context_window=16_384,
        default_output_reserve=4_096,
        aliases=("16k", "local-16k", "gpt-3.5-turbo"),
    ),
    ModelWindowProfile(
        id="qwen-coder-32k",
        provider="Alibaba / Ollama",
        display_name="Qwen2.5-Coder / Local 32K",
        context_window=32_768,
        default_output_reserve=4_096,
        aliases=(
            "32k",
            "ollama-32k",
            "local-32k",
            "qwen-coder",
            "qwen-2.5-coder",
            "qwen-2.5-coder-32b",
            "qwen2.5-coder",
            "qwen2.5-coder:32b",
            "llama-32k",
        ),
    ),
    ModelWindowProfile(
        id="deepseek-r1-64k",
        provider="DeepSeek",
        display_name="DeepSeek-R1 / Local 64K",
        context_window=65_536,
        default_output_reserve=8_192,
        aliases=("64k", "deepseek-r1", "r1", "ollama-64k", "local-64k"),
    ),
    ModelWindowProfile(
        id="gpt-4o",
        provider="OpenAI",
        display_name="GPT-4o (128K)",
        context_window=128_000,
        default_output_reserve=16_384,
        aliases=(
            "128k",
            "gpt-4o-mini",
            "gpt4o",
            "gpt-4-turbo",
            "llama-3.1-128k",
            "llama-3.3-70b",
        ),
    ),
    ModelWindowProfile(
        id="deepseek-v3",
        provider="DeepSeek",
        display_name="DeepSeek-V3 / Qwen-Coder (128K)",
        context_window=131_072,
        default_output_reserve=8_192,
        aliases=("deepseek", "deepseek-chat", "qwen-2.5-coder-128k", "qwen3-coder"),
    ),
    ModelWindowProfile(
        id="claude-sonnet-4",
        provider="Anthropic",
        display_name="Claude Sonnet 4 / Opus 4 (200K)",
        context_window=200_000,
        default_output_reserve=16_000,
        aliases=(
            "200k",
            "claude",
            "claude-sonnet",
            "claude-opus",
            "claude-opus-4",
            "claude-3-7-sonnet",
            "claude-3.7-sonnet",
            "claude-3-5-sonnet",
            "claude-3.5-sonnet",
            "claude-3-5-haiku",
            "claude-haiku",
            "sonnet",
            "opus",
        ),
    ),
    ModelWindowProfile(
        id="o3",
        provider="OpenAI",
        display_name="OpenAI o3 / o4-mini (200K)",
        context_window=200_000,
        default_output_reserve=32_768,
        aliases=("o4-mini", "o3-mini", "o1", "openai-o3", "openai-o4-mini"),
    ),
    ModelWindowProfile(
        id="claude-sonnet-1m",
        provider="Anthropic",
        display_name="Claude Sonnet / Opus (1M)",
        context_window=1_000_000,
        default_output_reserve=32_000,
        aliases=("claude-1m", "sonnet-1m", "opus-1m"),
    ),
    ModelWindowProfile(
        id="gemini-2.5-pro",
        provider="Google",
        display_name="Gemini 2.5 Pro / Flash (1M)",
        context_window=1_048_576,
        default_output_reserve=65_536,
        aliases=(
            "1m",
            "gemini",
            "gemini-pro",
            "gemini-flash",
            "gemini-2.5-flash",
            "gemini-2.0-flash",
            "gpt-4.1",
            "gpt-4.1-mini",
        ),
    ),
    ModelWindowProfile(
        id="gemini-2m",
        provider="Google",
        display_name="Gemini Pro (2M Context)",
        context_window=2_097_152,
        default_output_reserve=65_536,
        aliases=("2m", "gemini-1.5-pro", "gemini-1.5-pro-2m", "gemini-pro-2m"),
    ),
)


def _normalize_model_key(raw: str) -> str:
    return re.sub(r"[\s_]+", "-", raw.strip().lower())


def _build_profile_lookup() -> dict[str, ModelWindowProfile]:
    lookup: dict[str, ModelWindowProfile] = {}
    for profile in MODEL_PROFILES:
        lookup[profile.id.lower()] = profile
        lookup[_normalize_model_key(profile.id)] = profile
        for alias in profile.aliases:
            lookup[alias.lower()] = profile
            lookup[_normalize_model_key(alias)] = profile
    return lookup


_PROFILE_LOOKUP: dict[str, ModelWindowProfile] = _build_profile_lookup()


def list_model_profiles() -> tuple[ModelWindowProfile, ...]:
    """Return all built-in curated LLM context window profiles."""
    return MODEL_PROFILES


def resolve_model_profile(name: str) -> ModelWindowProfile:
    """Resolve a model ID or shorthand alias (case-insensitive) to a ModelWindowProfile."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Model name must be a non-empty string")

    raw_key = name.strip().lower()
    profile = _PROFILE_LOOKUP.get(raw_key) or _PROFILE_LOOKUP.get(_normalize_model_key(name))
    if profile is None:
        valid_ids = ", ".join(p.id for p in MODEL_PROFILES)
        raise ValueError(f"Unknown model profile {name!r}. Valid profiles: {valid_ids}")
    return profile


def parse_token_spec(spec: str | int) -> int:
    """Parse an integer or shorthand token spec ('32k', '128K', '1.5M', '32_000', '64ki')."""
    if isinstance(spec, bool):
        raise ValueError(f"Token specification cannot be a boolean: {spec!r}")

    if isinstance(spec, int):
        if spec <= 0:
            raise ValueError(f"Token count must be positive, got {spec}")
        return spec

    if not isinstance(spec, str):
        raise ValueError(f"Token specification must be str or int, got {type(spec).__name__}")

    cleaned = spec.strip()
    if not cleaned:
        raise ValueError("Token specification cannot be empty")

    match = _TOKEN_SPEC_RE.match(cleaned)
    if match is None:
        raise ValueError(f"Invalid token specification: {spec!r}")

    num_str = match.group("num")
    unit_str = match.group("unit").lower()

    if unit_str not in _UNIT_MULTIPLIERS:
        raise ValueError(
            f"Unsupported token unit {match.group('unit')!r} in {spec!r} "
            "(expected k, ki, m, mi, or plain integer)"
        )

    value = float(num_str.replace("_", ""))
    if not math.isfinite(value) or value <= 0.0:
        raise ValueError(f"Token count must be positive, got {spec!r}")

    if unit_str == "" and "." in num_str:
        raise ValueError(
            f"Plain token count without unit suffix must be a whole integer, got {spec!r}"
        )

    tokens = round(value * _UNIT_MULTIPLIERS[unit_str])
    if tokens <= 0:
        raise ValueError(f"Token count must be positive, got {spec!r}")
    return int(tokens)


def compute_window_budget(
    *,
    model: str | None = None,
    window: str | int | None = None,
    reserve_output: int | None = None,
    system_overhead: int = 1200,
    fill_target: float = 0.95,
) -> int:
    """Compute safe packable input token budget for a target model or custom window."""
    if model is None and window is None:
        raise ValueError("Either 'model' or 'window' must be provided")

    if reserve_output is not None and (isinstance(reserve_output, bool) or reserve_output < 0):
        raise ValueError("reserve_output must be a non-negative integer")

    if isinstance(system_overhead, bool) or system_overhead < 0:
        raise ValueError("system_overhead must be a non-negative integer")

    if (
        isinstance(fill_target, bool)
        or not math.isfinite(fill_target)
        or fill_target <= 0.0
        or fill_target > 1.0
    ):
        raise ValueError("fill_target must be within (0.0, 1.0]")

    profile = resolve_model_profile(model) if model is not None else None

    if window is not None:
        context_window = parse_token_spec(window)
    else:
        assert profile is not None
        context_window = profile.context_window

    if reserve_output is not None:
        effective_reserve = reserve_output
    elif profile is not None and window is None:
        effective_reserve = profile.default_output_reserve
    elif profile is not None:
        effective_reserve = min(profile.default_output_reserve, context_window // 4)
    else:
        effective_reserve = min(32_768, context_window // 8)

    available_input = context_window - effective_reserve - system_overhead
    if available_input <= 0:
        raise ValueError(
            f"Context window ({context_window:,}) is smaller than reserved output "
            f"({effective_reserve:,}) + system overhead ({system_overhead:,})"
        )

    budget = int(available_input * fill_target)
    if budget <= 0:
        raise ValueError(
            f"Computed token budget is {budget}; increase window size or fill_target"
        )
    return budget


def _recommend_packing_mode(
    repo_tokens: int,
    skel_tokens: int,
    input_capacity: int,
) -> RecommendedMode:
    if repo_tokens <= input_capacity:
        return "full"
    if skel_tokens <= int(input_capacity * 0.80):
        return "auto-skeleton"
    if skel_tokens <= input_capacity:
        return "skeleton"
    return "multi-chunk"


def evaluate_window_fill(
    repo_tokens: int,
    *,
    skeleton_repo_tokens: int | None = None,
    profiles: Sequence[ModelWindowProfile] | None = None,
) -> list[WindowFillReport]:
    """Evaluate repository token utilization and recommended packing mode across model windows."""
    if isinstance(repo_tokens, bool) or repo_tokens < 0:
        raise ValueError("repo_tokens must be a non-negative integer")
    if skeleton_repo_tokens is not None and (
        isinstance(skeleton_repo_tokens, bool) or skeleton_repo_tokens < 0
    ):
        raise ValueError("skeleton_repo_tokens must be a non-negative integer")

    skel_tokens = (
        skeleton_repo_tokens
        if skeleton_repo_tokens is not None
        else min(repo_tokens, max(0, round(repo_tokens * 0.35)))
    )

    target_profiles = profiles if profiles is not None else MODEL_PROFILES
    reports: list[WindowFillReport] = []

    for prof in target_profiles:
        input_cap = max(1, prof.context_window - prof.default_output_reserve)
        fits = repo_tokens <= input_cap
        remaining = max(0, input_cap - repo_tokens)
        ratio = round(repo_tokens / input_cap, 4)
        mode = _recommend_packing_mode(repo_tokens, skel_tokens, input_cap)
        reports.append(
            WindowFillReport(
                model_id=prof.id,
                context_window=prof.context_window,
                used_tokens=repo_tokens,
                reserved_output=prof.default_output_reserve,
                remaining_input_tokens=remaining,
                fill_ratio=ratio,
                fits=fits,
                recommended_mode=mode,
            )
        )

    return reports


def _format_fill_bar(fill_ratio: float, *, width: int = 16, ascii_only: bool = False) -> str:
    clamped = max(0.0, min(1.0, fill_ratio))
    filled = round(clamped * width)
    fill_ch = "#" if ascii_only else "█"
    empty_ch = "." if ascii_only else "░"
    return f"[{(fill_ch * filled) + (empty_ch * (width - filled))}]"


def render_models_table(
    reports: Sequence[WindowFillReport],
    *,
    ascii_only: bool = False,
) -> str:
    """Render a visual Context Window Fill-Gauge table across evaluated model profiles."""
    if not reports:
        return "Context Window Fill-Gauge: no model profiles evaluated.\n"

    used = reports[0].used_tokens
    model_width = max(16, max(len(r.model_id) for r in reports))
    sep_ch = "-" if ascii_only else "─"

    header = (
        f"  {'Model':<{model_width}}  {'Window':>10}  {'Reserve':>8}  "
        f"{'Context Fill-Gauge':<26}  {'Remaining':>10}  {'Status':<6}  {'Recommended'}"
    )
    divider = f"  {sep_ch * (len(header) - 2)}"

    lines: list[str] = [
        f"ctxpack Context Window Fill-Gauge (Repository: {used:,} tokens)",
        "",
        header,
        divider,
    ]

    for r in reports:
        bar = _format_fill_bar(r.fill_ratio, width=16, ascii_only=ascii_only)
        pct = min(999.9, r.fill_ratio * 100.0)
        pct_label = ">999%" if r.fill_ratio * 100.0 > 999.9 else f"{pct:5.1f}%"
        gauge = f"{bar} {pct_label:>6}"
        if ascii_only:
            status = "FITS" if r.fits else "OVER"
        else:
            status = "✓ FITS" if r.fits else "✗ OVER"
        lines.append(
            f"  {r.model_id:<{model_width}}  {r.context_window:>10,}  {r.reserved_output:>8,}  "
            f"{gauge:<26}  {r.remaining_input_tokens:>10,}  {status:<6}  {r.recommended_mode}"
        )

    return "\n".join(lines) + "\n"


def _normalize_rel_path(path: str) -> str:
    norm = path.strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _is_immutable_static_entry(rel_path: str) -> bool:
    """Return True if rel_path is a top-level package manifest or architecture doc (Tier 0)."""
    norm = _normalize_rel_path(rel_path)
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return False
    basename_lower = parts[-1].lower()
    if len(parts) == 1 and basename_lower in _TIER0_MANIFEST_NAMES:
        return True
    if len(parts) <= 2 and basename_lower in _TIER0_DOC_NAMES:
        return True
    return False


def order_entries_for_kv_cache(
    entries: Sequence[PackedEntry],
    *,
    volatile_paths: Iterable[str] = frozenset(),
) -> list[PackedEntry]:
    """Order packed entries into 3 deterministic tiers to maximize LLM prefix KV-cache hits.

    Tier 0 (Immutable Static Prefix): Top-level manifests & architecture docs, sorted by rel_path.
    Tier 1 (Stable Structural Prefix): All `mode == "skeleton"` entries, sorted by rel_path.
    Tier 2 (Active Implementation Suffix): Non-volatile `mode == "full"` files sorted by rel_path,
        followed LAST by `volatile_paths` focal files at the very tail of the prompt.
    """
    volatile_norm = frozenset(_normalize_rel_path(p) for p in volatile_paths if p.strip())

    def _cache_sort_key(entry: PackedEntry) -> tuple[int, str]:
        norm_path = _normalize_rel_path(entry.rel_path)
        if norm_path in volatile_norm:
            return (3, entry.rel_path)
        if _is_immutable_static_entry(norm_path):
            return (0, entry.rel_path)
        if entry.mode == "skeleton":
            return (1, entry.rel_path)
        return (2, entry.rel_path)

    return sorted(entries, key=_cache_sort_key)


__all__ = [
    "MODEL_PROFILES",
    "ModelWindowProfile",
    "RecommendedMode",
    "WindowFillReport",
    "compute_window_budget",
    "evaluate_window_fill",
    "list_model_profiles",
    "order_entries_for_kv_cache",
    "parse_token_spec",
    "render_models_table",
    "resolve_model_profile",
]
