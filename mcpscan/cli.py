"""Command-line interface for MCPScan (typer)."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from mcpscan.config import LLMProvider, Severity, load_settings
from mcpscan.models import ScanResult
from mcpscan.report import graph_to_mermaid, to_sarif, write_html
from mcpscan.report.html import render_html
from mcpscan.rules.engine import load_catalog
from mcpscan.scanner import Scanner, diff_scans
from mcpscan.version import __version__

app = typer.Typer(add_completion=False, help="MCP / Agentic-AI supply-chain security scanner.")
console = Console()


def _severity_style(severity: Severity) -> str:
    styles = {
        Severity.CRITICAL: "bold red",
        Severity.HIGH: "red",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "cyan",
        Severity.INFO: "dim",
    }
    return styles.get(severity, "white")


def _print_table(result: ScanResult) -> None:
    table = Table(title=f"MCPScan v{result.scanner_version} — risk {result.risk_score}/100")
    table.add_column("Severity")
    table.add_column("Rule")
    table.add_column("OWASP")
    table.add_column("Tool")
    table.add_column("Detail", overflow="fold")

    sorted_findings = sorted(result.findings, key=lambda f: -f.severity.rank)

    for finding in sorted_findings:
        table.add_row(
            f"[{_severity_style(finding.severity)}]{finding.severity.value.upper()}[/]",
            finding.rule_id,
            finding.owasp_mcp_id or "-",
            finding.tool or "-",
            finding.title,
        )
    console.print(table)

    if result.chains:
        console.print(f"\n[bold]Toxic flows:[/] {len(result.chains)}")
        for chain in result.chains:
            hops = " -> ".join(step.tool for step in chain.path)
            console.print(f"  [{_severity_style(chain.severity)}]{chain.flow_type}[/]: {hops}")


@app.command()
def scan(
    targets: str = typer.Option(
        ".", "--targets", "-t", help="Comma-separated list of config files or directories."
    ),
    fmt: str = typer.Option("table", "--format", "-f", help="Output format: table|sarif|json|html"),
    out: str | None = typer.Option(
        None, "--out", "-o", help="Output file path (for non-table formats)."
    ),
    fail_on: str = typer.Option(
        "high", "--fail-on", help="Min severity for non-zero exit: info|low|medium|high|critical"
    ),
    include_clients: bool = typer.Option(
        False, "--include-clients", help="Scan known client configs."
    ),
    semantic: bool = typer.Option(False, "--semantic", help="Enable semantic analysis."),
    dynamic: bool = typer.Option(
        False, "--dynamic", help="Enable dynamic behavioral (ATPA) analysis."
    ),
    llm: str | None = typer.Option(
        None, "--llm", help="LLM judge provider:model, e.g. 'ollama:qwen2.5-coder'."
    ),
    save_history: bool = typer.Option(
        True, "--save-history/--no-history", help="Save scan to history."
    ),
) -> None:
    """Scan MCP servers for supply-chain security issues."""

    # 1. Parse Targets
    target_paths = [Path(t.strip()) for t in targets.split(",") if t.strip()]
    if not target_paths:
        console.print("[red]Error: No valid targets provided.[/]")
        raise typer.Exit(code=1)

    # 2. Validate Fail-On Severity
    try:
        fail_severity = Severity(fail_on.lower())
    except ValueError:
        valid_opts = ", ".join([s.value for s in Severity])
        console.print(f"[red]Error: Invalid --fail-on '{fail_on}'. Must be one of: {valid_opts}[/]")
        raise typer.Exit(code=1) from None

    # 3. Build Settings Overrides
    overrides: dict[str, object] = {
        "enable_semantic": semantic,
        "enable_dynamic": dynamic,
        "fail_on": fail_severity,
    }

    if llm:
        provider, _, model = llm.partition(":")
        try:
            overrides["llm_provider"] = LLMProvider(provider)
            overrides["allow_remote_llm"] = True
            if model:
                overrides["llm_model"] = model
        except ValueError:
            console.print(f"[red]Error: Unknown LLM provider '{provider}'.[/]")
            raise typer.Exit(code=1) from None

    settings = load_settings(**overrides)

    # 4. Execute Scan
    scanner = Scanner(settings=settings)
    try:
        result = scanner.scan_targets(target_paths, include_clients=include_clients)
    except Exception as e:
        console.print(f"[red]Critical Error during scan: {e}[/]")
        raise typer.Exit(code=1) from e

    # 5. Save to History
    if save_history:
        try:
            from mcpscan.history import ScanStore

            store = ScanStore()
            scan_id = store.save(result)
            console.print(f"[dim]Scan saved to history: {scan_id}[/]")
            store.close()
        except Exception:
            pass  # History save failure should never break scanning

    # 6. Output Results
    if fmt == "table":
        _print_table(result)
    elif fmt == "json":
        payload = result.model_dump(mode="json")
        output_content = json.dumps(payload, indent=2, default=str)
        _emit(output_content, out)
    elif fmt == "sarif":
        sarif_data = to_sarif(result)
        output_content = json.dumps(sarif_data, indent=2)
        _emit(output_content, out)
    elif fmt == "html":
        tools = [t for s in result.servers for t in s.tools]
        from mcpscan.graph import build_capability_graph

        mermaid = graph_to_mermaid(build_capability_graph(tools))

        if out:
            write_html(result, Path(out), mermaid)
            console.print(f"[green]Wrote HTML report to {out}[/]")
        else:
            html_content = render_html(result, mermaid)
            console.print(html_content)
    else:
        console.print(f"[red]Error: Unknown format '{fmt}'. Use table, json, sarif, or html.[/]")
        raise typer.Exit(code=1)

    # 7. Exit Code Logic
    max_sev = result.max_severity()
    if result.findings and max_sev.rank >= fail_severity.rank:
        console.print(
            f"\n[red]Failing: Max severity {max_sev.value} >= Threshold {fail_severity.value}[/]"
        )
        raise typer.Exit(code=1)


@app.command()
def diff(
    base: str = typer.Option(..., "--base", help="Path to baseline scan JSON."),
    head: str = typer.Option(..., "--head", help="Path to new scan JSON."),
) -> None:
    """Diff two scan JSON files to detect tool drift (rug-pull)."""

    base_path = Path(base)
    head_path = Path(head)

    if not base_path.exists():
        console.print(f"[red]Error: Base file not found: {base_path}[/]")
        raise typer.Exit(code=1)
    if not head_path.exists():
        console.print(f"[red]Error: Head file not found: {head_path}[/]")
        raise typer.Exit(code=1)

    try:
        base_result = ScanResult.model_validate_json(base_path.read_text(encoding="utf-8"))
        head_result = ScanResult.model_validate_json(head_path.read_text(encoding="utf-8"))
    except Exception as e:
        console.print(f"[red]Error parsing JSON files: {e}[/]")
        raise typer.Exit(code=1) from e

    findings = diff_scans(base_result, head_result)

    if not findings:
        console.print("[green]No tool drift detected.[/]")
        return

    for finding in findings:
        console.print(f"[red]{finding.rule_id}[/] {finding.tool}: {finding.message}")

    raise typer.Exit(code=1)


@app.command()
def rules() -> None:
    """List the rule catalog with OWASP MCP mappings."""
    catalog = load_catalog()
    table = Table(title=f"MCPScan rule catalog v{catalog.catalog_version}")
    table.add_column("ID")
    table.add_column("OWASP")
    table.add_column("Severity")
    table.add_column("Category")
    table.add_column("Title")
    for rule in catalog.rules:
        table.add_row(
            rule.id, rule.owasp_mcp_id, rule.default_severity.value, rule.category, rule.title
        )
    console.print(table)


@app.command()
def history(
    limit: int = typer.Option(20, "--limit", "-n", help="Number of scans to show."),
    trends: bool = typer.Option(False, "--trends", help="Show risk score trends."),
    top_rules: bool = typer.Option(False, "--top-rules", help="Show most frequent findings."),
) -> None:
    """View scan history and trends."""
    from mcpscan.history import ScanStore

    store = ScanStore()

    if trends:
        trend_data = store.get_finding_trends(limit)
        if not trend_data:
            console.print("[dim]No scan history yet.[/]")
            store.close()
            return
        table = Table(title="Risk Score Trends")
        table.add_column("Scan ID")
        table.add_column("Date")
        table.add_column("Risk")
        table.add_column("Findings")
        table.add_column("Critical")
        table.add_column("High")
        table.add_column("Medium")
        for entry in trend_data:
            counts = entry["severity_counts"]
            table.add_row(
                entry["scan_id"][:8],
                entry["started_at"][:19],
                str(entry["risk_score"]),
                str(entry["finding_count"]),
                str(counts.get("critical", 0)),
                str(counts.get("high", 0)),
                str(counts.get("medium", 0)),
            )
        console.print(table)
    elif top_rules:
        rules_data = store.get_top_rules(limit)
        if not rules_data:
            console.print("[dim]No findings in history yet.[/]")
            store.close()
            return
        table = Table(title="Most Frequent Findings")
        table.add_column("Rule ID")
        table.add_column("Severity")
        table.add_column("Count")
        table.add_column("Avg Confidence")
        for entry in rules_data:
            table.add_row(
                entry["rule_id"],
                entry["severity"],
                str(entry["count"]),
                f"{entry['avg_confidence']:.2f}",
            )
        console.print(table)
    else:
        scans = store.list_scans(limit)
        if not scans:
            console.print(
                "[dim]No scan history yet. Run 'mcpscan scan' to create your first scan.[/]"
            )
            store.close()
            return
        table = Table(title=f"Scan History (last {limit})")
        table.add_column("ID")
        table.add_column("Date")
        table.add_column("Mode")
        table.add_column("Risk")
        table.add_column("Findings")
        table.add_column("Chains")
        table.add_column("Servers")
        for s in scans:
            table.add_row(
                s.scan_id[:8],
                s.started_at[:19],
                s.mode,
                str(s.risk_score),
                str(s.finding_count),
                str(s.chain_count),
                ", ".join(s.servers[:3]) + ("..." if len(s.servers) > 3 else ""),
            )
        console.print(table)

    store.close()


@app.command()
def watch(
    targets: str = typer.Option(
        ".", "--targets", "-t", help="Comma-separated list of config files or directories."
    ),
    interval: int = typer.Option(30, "--interval", "-i", help="Seconds between scans."),
    fail_on: str = typer.Option("critical", "--fail-on", help="Severity threshold for alerts."),
) -> None:
    """Continuously monitor MCP configs for changes and drift."""

    target_paths = [Path(t.strip()) for t in targets.split(",") if t.strip()]
    try:
        fail_severity = Severity(fail_on.lower())
    except ValueError:
        console.print(f"[red]Invalid --fail-on: {fail_on}[/]")
        raise typer.Exit(code=1) from None

    console.print(f"[bold]Watching[/] {', '.join(str(t) for t in target_paths)} every {interval}s")
    console.print(f"Alert threshold: {fail_severity.value} | Press Ctrl+C to stop\n")

    settings = load_settings(fail_on=fail_severity)
    scanner = Scanner(settings=settings)
    last_hash: str | None = None
    scan_count = 0

    try:
        while True:
            scan_count += 1
            result = scanner.scan_targets(target_paths)
            current_hash = result.findings_hash()

            if last_hash is None:
                console.print(
                    f"[dim]Scan #{scan_count}[/] — baseline established, risk={result.risk_score}/100, "
                    f"findings={len(result.findings)}, chains={len(result.chains)}"
                )
            elif current_hash != last_hash:
                console.print(f"\n[bold red]⚠ DRIFT DETECTED[/] on scan #{scan_count}!")
                console.print(
                    f"  Risk score: {result.risk_score}/100 | Findings: {len(result.findings)}"
                )
                _print_table(result)
            else:
                console.print(
                    f"[dim]Scan #{scan_count}[/] — no changes (risk={result.risk_score}/100)"
                )

            # Save to history
            try:
                from mcpscan.history import ScanStore

                store = ScanStore()
                store.save(result)
                store.close()
            except Exception:
                pass

            last_hash = current_hash
            time.sleep(interval)
    except KeyboardInterrupt:
        console.print(f"\n[dim]Watch stopped after {scan_count} scan(s).[/]")


@app.command()
def evaluate(
    corpus: str = typer.Option(
        "./examples", "--corpus", "-c", help="Path to the evaluation corpus directory."
    ),
    out: str | None = typer.Option(None, "--out", "-o", help="Output JSON file for results."),
    semantic: bool = typer.Option(
        False, "--semantic", help="Enable semantic analysis in evaluation."
    ),
) -> None:
    """Evaluate scanner accuracy against a labeled corpus."""
    from mcpscan.evaluation import EvaluationHarness

    corpus_path = Path(corpus)
    if not corpus_path.is_dir():
        console.print(f"[red]Error: Corpus directory not found: {corpus_path}[/]")
        raise typer.Exit(code=1)

    settings = load_settings(enable_semantic=semantic)
    harness = EvaluationHarness(settings=settings)
    result = harness.evaluate(corpus_path)

    # Summary table
    table = Table(title=f"Evaluation Results ({result.corpus_size} examples)")
    table.add_column("Metric")
    table.add_column("Value")
    table.add_row("Macro Precision", f"{result.macro_precision:.2%}")
    table.add_row("Macro Recall", f"{result.macro_recall:.2%}")
    table.add_row("Macro F1", f"{result.macro_f1:.2%}")
    console.print(table)

    # Per-rule table
    if result.per_rule:
        rule_table = Table(title="Per-Rule Metrics")
        rule_table.add_column("Rule ID")
        rule_table.add_column("TP")
        rule_table.add_column("FP")
        rule_table.add_column("FN")
        rule_table.add_column("Precision")
        rule_table.add_column("Recall")
        rule_table.add_column("F1")
        for rule_id, metrics in sorted(result.per_rule.items()):
            rule_table.add_row(
                rule_id,
                str(metrics.true_positives),
                str(metrics.false_positives),
                str(metrics.false_negatives),
                f"{metrics.precision:.2%}",
                f"{metrics.recall:.2%}",
                f"{metrics.f1:.2%}",
            )
        console.print(rule_table)

    # Per-example details
    for example in result.per_example:
        if example.get("false_negatives"):
            console.print(
                f"  [yellow]MISS[/] {example['name']}: missed {example['false_negatives']}"
            )
        if example.get("false_positives"):
            console.print(
                f"  [cyan]EXTRA[/] {example['name']}: unexpected {example['false_positives']}"
            )

    if out:
        Path(out).write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
        console.print(f"\n[green]Wrote evaluation results to {out}[/]")


@app.command()
def version() -> None:
    """Print the scanner version."""
    console.print(__version__)


def _emit(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text, encoding="utf-8")
        console.print(f"[green]Wrote output to {out}[/]")
    else:
        sys.stdout.write(text + "\n")


if __name__ == "__main__":  # pragma: no cover
    app()
