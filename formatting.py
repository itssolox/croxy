"""Build the Telegram result messages from check results."""
from __future__ import annotations

from collections import Counter
from html import escape

from checker import CheckResult

_FLAG_OFFSET = 127397  # regional indicator offset


def _flag(cc: str | None) -> str:
    if not cc or len(cc) != 2 or not cc.isalpha():
        return ""
    return "".join(chr(ord(c.upper()) + _FLAG_OFFSET) for c in cc)


def flag_emoji(cc: str | None) -> str:
    """Public helper for country-code flags (used by the live dashboard)."""
    return _flag(cc)


def _ping_badge(ms: int | None) -> str:
    if ms is None:
        return "—"
    if ms < 500:
        return f"🟢 {ms}ms"
    if ms < 1500:
        return f"🟡 {ms}ms"
    return f"🔴 {ms}ms"


def _fmt_result(r: CheckResult, rank: int | None = None) -> str:
    prefix = f"{rank}. " if rank else ""
    flag = _flag(r.country_code)
    loc = " ".join(x for x in [flag, r.country, r.city] if x)
    line = f"{prefix}<code>{escape(r.as_line())}</code>\n     {_ping_badge(r.latency_ms)}"
    if loc:
        line += f"  •  {escape(loc)}"
    if r.isp:
        line += f"\n     🏷 {escape(r.isp)}"
    return line


_CATEGORY_TITLES = {
    "socks5": "🧦 SOCKS5",
    "socks4": "🧦 SOCKS4",
    "http": "🌐 HTTP/HTTPS",
    "residential": "🏠 RESIDENTIAL",
    "datacenter": "🏢 DATACENTER",
    "rotating": "🔄 ROTATING",
}


def build_summary(
    total: int,
    working: list[CheckResult],
    elapsed: float,
    *,
    stopped: bool = False,
    extracted: int | None = None,
) -> str:
    """Completion dashboard with protocol / type / geography breakdowns."""
    extracted = total if extracted is None else extracted
    dead = total - len(working)
    rate = (len(working) / total * 100) if total else 0
    speed = (total / elapsed) if elapsed > 0 else 0
    lines = [
        "⏹ <b>CHECK STOPPED — PARTIAL RESULTS</b>"
        if stopped
        else "✨ <b>PROXY CHECK COMPLETE</b>",
        "━━━━━━━━━━━━━━━━━━",
        f"📥 Extracted: <b>{extracted:,}</b>   🔎 Checked: <b>{total:,}</b>",
        f"✅ Live: <b>{len(working):,}</b>   ❌ Dead: <b>{dead:,}</b>",
        f"📈 Success rate: <b>{rate:.1f}%</b>",
    ]
    if elapsed > 0:
        lines.append(f"🚀 Average speed: <b>{speed:,.0f}/s</b>   ⏱ <b>{elapsed:.1f}s</b>")
    if stopped:
        lines.append("⚠️ Stopped early — results are partial.")

    if working:
        protocols = Counter(
            result.protocol.value for result in working if result.protocol
        )
        residential = sum(1 for result in working if result.is_residential)
        datacenter = sum(1 for result in working if result.is_datacenter)
        rotating = sum(1 for result in working if result.is_rotating)
        countries = {
            result.country_code.upper()
            for result in working
            if result.country_code
        }
        latencies = [
            result.latency_ms
            for result in working
            if result.latency_ms is not None
        ]
        fastest = working[0]
        lines.extend(
            [
                "━━━━━━━━━━━━━━━━━━",
                f"🌐 HTTP <b>{protocols['http']:,}</b>   "
                f"🧦 SOCKS5 <b>{protocols['socks5']:,}</b>   "
                f"🧦 SOCKS4 <b>{protocols['socks4']:,}</b>",
                f"🏠 Residential <b>{residential:,}</b>   "
                f"🏢 Datacenter <b>{datacenter:,}</b>   "
                f"🔄 Rotating <b>{rotating:,}</b>",
                f"🌍 Countries: <b>{len(countries)}</b>"
                + (
                    f"   ⚡ Avg ping: <b>{sum(latencies) // len(latencies)}ms</b>"
                    if latencies
                    else ""
                ),
            ]
        )
        if fastest.latency_ms is not None:
            flag = _flag(fastest.country_code)
            where = " ".join(
                part for part in (flag, fastest.country) if part
            )
            lines.append(
                f"🏆 Fastest: <b>{fastest.latency_ms}ms</b>"
                + (f"  {escape(where)}" if where else "")
            )
    return "\n".join(lines)


def build_category_message(
    category: str,
    items: list[CheckResult],
    top_n: int = 10,
    offset: int = 0,
) -> str:
    """Build one latency-ranked category view for an inline result button."""
    title = _CATEGORY_TITLES.get(category, category.upper())
    offset = max(0, min(offset, max(0, len(items) - 1))) if items else 0
    shown = items[offset : offset + top_n]
    header = f"{title}  —  <b>{len(items)}</b> live"
    if not shown:
        return (
            f"{header}\n"
            "━━━━━━━━━━━━━━━━━━\n"
            "No live proxies were found in this category."
        )
    start = offset + 1
    end = offset + len(shown)
    if offset == 0:
        intro = f"<b>Top {len(shown)} by ping</b>"
    else:
        intro = f"<b>Showing {start:,}–{end:,} by ping</b>"
    body = "\n".join(
        _fmt_result(result, offset + index + 1)
        for index, result in enumerate(shown)
    )
    return (
        f"{header}\n"
        "━━━━━━━━━━━━━━━━━━\n"
        f"{intro}\n\n"
        f"{body}"
    )


def build_fastest_message(items: list[CheckResult], top_n: int = 10) -> str:
    """Overall fastest working proxies across every category."""
    shown = items[:top_n]
    header = f"⚡ FASTEST OVERALL  —  <b>{len(items)}</b> live"
    if not shown:
        return (
            f"{header}\n"
            "━━━━━━━━━━━━━━━━━━\n"
            "No live proxies were found."
        )
    body = "\n".join(_fmt_result(r, i + 1) for i, r in enumerate(shown))
    return (
        f"{header}\n"
        "━━━━━━━━━━━━━━━━━━\n"
        f"<b>Top {len(shown)} by ping</b>\n\n"
        f"{body}"
    )


def build_forward_summary(working: list[CheckResult], source: str) -> str | None:
    """Build the summary shown above forwarded result-menu buttons."""
    if not working:
        return None
    lines = [
        f"🚀 <b>{len(working)} LIVE PROXIES</b> — via {escape(source)}",
        "━━━━━━━━━━━━━━━━━━",
        "Forwarded proxy check results",
    ]
    fastest = working[0].latency_ms
    if fastest is not None:
        lines.append(f"⚡ Fastest: <b>{fastest}ms</b>")
    return "\n".join(lines)


def build_txt_export(working: list[CheckResult]) -> str:
    """Plain text file body — preserve each proxy's supplied representation."""
    return "\n".join(r.as_input_line() for r in working)
