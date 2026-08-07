"""Privacy-first console and standalone HTML reporting.

The reporter intentionally describes *observations* rather than issuing a device
verdict.  A backup or diagnostic archive is only a partial view of an iPhone;
therefore an empty finding set is rendered as "no known indicators detected in
the analyzed artifacts", never as "clean" or "safe".
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from hashlib import sha256
from html import escape
import json
import os
from pathlib import Path
import tempfile
from typing import Any
import unicodedata


PRODUCT_NAME = "Antiware iOS"
NO_INDICATORS = "Nessun indicatore noto rilevato negli artefatti analizzati"


def report_to_dict(report: Any) -> dict[str, Any]:
    """Return a detached, JSON-compatible report mapping.

    ``ScanReport`` exposes ``to_dict``.  Supporting mappings and dataclasses as
    well keeps the renderer useful for saved reports and tests without coupling
    it to the scanner implementation.
    """

    if isinstance(report, Mapping):
        value = dict(report)
    elif callable(getattr(report, "to_dict", None)):
        value = report.to_dict()
    elif is_dataclass(report):
        value = asdict(report)
    else:
        raise TypeError("Il report deve essere una mappatura o esporre to_dict().")

    if not isinstance(value, Mapping):
        raise TypeError("to_dict() deve restituire una mappatura.")
    # A JSON round-trip prevents a caller from mutating the rendered structure
    # underneath us and confirms that the on-disk format is serializable.
    try:
        return json.loads(json.dumps(value, ensure_ascii=False, default=str))
    except (TypeError, ValueError) as exc:
        raise TypeError(f"Report non serializzabile in JSON: {exc}") from exc


def write_json_report(
    report: Any, destination: str | Path, *, overwrite: bool = False
) -> Path:
    """Write the canonical report JSON atomically and return its path."""

    payload = json.dumps(
        report_to_dict(report),
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    )
    return _atomic_write(destination, payload + "\n", overwrite=overwrite)


def render_console_report(report: Any) -> str:
    """Build a concise, terminal-safe Italian summary."""

    data = report_to_dict(report)
    findings = _records(data.get("findings"))
    posture = _records(data.get("posture_findings", data.get("posture")))
    stats = _mapping(data.get("stats"))
    warnings = _strings(data.get("warnings"))

    state, _state_class, _state_detail = _report_state(data, findings, posture)
    lines = [
        PRODUCT_NAME,
        f"Stato: {state}",
        f"Ambito: {_privacy_source(data.get('target_ref') or data.get('target'))}",
        _console_coverage(stats),
        f"Regole caricate: {_number(data.get('rules_loaded', 0))}",
        f"Ruleset SHA-256: {_display(data.get('ruleset_sha256'), fallback='non disponibile')}",
        f"Controlli di postura da valutare: {_number(len(posture))}",
    ]

    if findings:
        lines.extend(["", "Indicatori:"])
        for index, finding in enumerate(findings, start=1):
            severity = _display(_first(finding, "severity", default="non classificata"))
            title = _display(
                _first(finding, "rule_name", "title", "rule_id", default="Indicatore")
            )
            rule_id = _display(_first(finding, "rule_id", default="n/d"))
            confidence = _display(_first(finding, "confidence", default="non dichiarata"))
            source = _finding_source(finding)
            evidence = _display(
                _first(finding, "match", "indicator", "evidence", default="non esposta")
            )
            explanation = _display(
                _first(finding, "explanation", default="Richiede verifica contestuale.")
            )
            remediation = _finding_remediation(finding)
            lines.extend(
                [
                    f"  {index}. [{severity.upper()}] {title} ({rule_id})",
                    f"     Confidenza dichiarata dalla regola: {confidence}",
                    f"     Fonte: {source}",
                    f"     Evidenza: {evidence}",
                    f"     Perché conta: {explanation}",
                    f"     Prossimo passo: {remediation}",
                ]
            )

    if posture:
        lines.extend(["", "Postura di sicurezza:"])
        for item in posture:
            title = _display(_first(item, "title", "check_id", default="Controllo"))
            status = _display(_first(item, "status", "severity", default="da verificare"))
            recommendation = _display(
                _first(
                    item,
                    "recommendation",
                    "remediation",
                    default="Verificare manualmente l'impostazione.",
                )
            )
            lines.append(f"  - {title} — {status}: {recommendation}")

    if warnings:
        lines.extend(["", "Avvertenze e limiti:"])
        lines.extend(f"  - {warning}" for warning in warnings)

    lines.extend(
        [
            "",
            (
                "Nota: l'assenza di corrispondenze note non esclude compromissioni, "
                "indicatori non ancora pubblici o artefatti non presenti nell'input."
            ),
        ]
    )
    return "\n".join(lines)


def render_html_report(report: Any, *, title: str | None = None) -> str:
    """Render a self-contained, script-free and network-free HTML dashboard."""

    data = report_to_dict(report)
    findings = _records(data.get("findings"))
    posture = _records(data.get("posture_findings", data.get("posture")))
    stats = _mapping(data.get("stats"))
    warnings = _strings(data.get("warnings"))
    limits = _mapping(data.get("limits"))
    report_title = title or f"{PRODUCT_NAME} · Report locale"

    state_label, state_class, state_detail = _report_state(data, findings, posture)

    target = _privacy_source(data.get("target_ref") or data.get("target"))
    started = _display(_first(data, "started_at", default="non disponibile"))
    completed = _display(
        _first(data, "completed_at", "finished_at", default="non disponibile")
    )
    generated = _display(
        _first(
            data,
            "generated_at",
            default=datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        )
    )
    scan_id = _display(_first(data, "scan_id", default="non disponibile"))
    target_type = _display(_first(data, "target_type", default="auto-rilevato"))

    findings_html = "".join(
        _render_finding(index, finding)
        for index, finding in enumerate(findings, start=1)
    )
    if not findings_html:
        empty_mark = "✓" if data.get("analysis_status") == "no_known_indicators" else "!"
        findings_html = f"""
          <div class="empty-state" role="status">
            <span class="empty-mark" aria-hidden="true">{_h(empty_mark)}</span>
            <div>
              <h3>{_h(state_label)}</h3>
              <p>{_h(state_detail)}</p>
            </div>
          </div>"""

    posture_html = "".join(_render_posture(item) for item in posture)
    if not posture_html:
        posture_html = """
          <div class="empty-state neutral">
            <span class="empty-mark" aria-hidden="true">—</span>
            <div>
              <h3>Nessuna osservazione di postura disponibile</h3>
              <p>I controlli di postura possono essere stati disattivati o non applicabili
              agli artefatti forniti.</p>
            </div>
          </div>"""

    remediation_html = _render_remediation(findings, posture)
    warnings_html = "".join(f"<li>{_h(item)}</li>" for item in warnings)
    if not warnings_html:
        warnings_html = "<li>Nessuna avvertenza aggiuntiva prodotta dallo scanner.</li>"

    discovered = _first(
        stats, "artifacts_discovered", "files_discovered", "files_seen", default=0
    )
    scanned = _first(stats, "artifacts_scanned", "files_scanned", default=0)
    skipped = _first(stats, "artifacts_skipped", "files_skipped", "skipped", default=0)
    bytes_scanned = _first(stats, "bytes_scanned", "bytes_read", default=0)
    coverage_rows = [
        ("Artefatti individuati", _number(discovered)),
        ("Artefatti analizzati", _number(scanned)),
        ("Artefatti saltati", _number(skipped)),
        ("Dati letti", _human_bytes(bytes_scanned)),
        ("Membri di archivi", _number(_first(stats, "archive_members", default=0))),
        ("Corrispondenze IOC", _number(_first(stats, "ioc_matches", default=len(findings)))),
        ("Avvertenze", _number(_first(stats, "warnings", default=len(warnings)))),
    ]
    coverage_html = "".join(
        f"<tr><th scope=\"row\">{_h(label)}</th><td>{_h(value)}</td></tr>"
        for label, value in coverage_rows
    )

    limit_rows = "".join(
        f"<li><span>{_h(str(key).replace('_', ' '))}</span><strong>{_h(_display(value))}</strong></li>"
        for key, value in limits.items()
    )
    if not limit_rows:
        limit_rows = (
            "<li><span>Limiti operativi</span>"
            "<strong>predefiniti dello scanner</strong></li>"
        )

    rule_count = data.get("rules_loaded", 0)
    ruleset_sha256 = _display(data.get("ruleset_sha256"), fallback="non disponibile")
    pack_ids = _display(data.get("rule_pack_ids"), fallback="nessun ID dichiarato")
    schema_version = _display(data.get("schema_version", "n/d"))

    # The Content-Security-Policy intentionally blocks every active/networked
    # resource.  Inline CSS is the only exception; the document contains no JS.
    return f"""<!doctype html>
<html lang="it">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark light">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src 'none'; connect-src 'none'; script-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'">
  <title>{_h(report_title)}</title>
  <style>
    :root {{
      color-scheme: dark;
      --bg: #071319;
      --panel: #0d2028;
      --panel-2: #112a33;
      --line: #28444d;
      --text: #f2f7f6;
      --muted: #aac0c3;
      --accent: #62e6c4;
      --accent-ink: #03241c;
      --amber: #ffd17a;
      --red: #ff9a91;
      --blue: #8bcdf4;
      --radius: 18px;
      font-family: Inter, ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    html {{ scroll-behavior: smooth; }}
    body {{
      margin: 0;
      background:
        radial-gradient(circle at 90% -10%, rgba(98, 230, 196, .13), transparent 34rem),
        var(--bg);
      color: var(--text);
      font-size: 16px;
      line-height: 1.55;
    }}
    a {{ color: var(--accent); }}
    :focus-visible {{ outline: 3px solid var(--amber); outline-offset: 3px; }}
    .skip-link {{
      position: absolute; left: 1rem; top: -6rem; z-index: 10;
      background: var(--accent); color: var(--accent-ink); padding: .7rem 1rem;
      border-radius: .6rem; font-weight: 800;
    }}
    .skip-link:focus {{ top: 1rem; }}
    .wrap {{ width: min(1120px, calc(100% - 2rem)); margin: 0 auto; }}
    header {{ padding: 2.2rem 0 1.2rem; }}
    .brand {{ display: flex; gap: .8rem; align-items: center; font-weight: 850; letter-spacing: .01em; }}
    .brand-mark {{
      display: grid; place-items: center; width: 2.2rem; height: 2.2rem;
      border-radius: .7rem; background: var(--accent); color: var(--accent-ink);
      font-size: .85rem; font-weight: 950;
    }}
    .eyebrow {{ color: var(--accent); text-transform: uppercase; letter-spacing: .12em; font-size: .75rem; font-weight: 850; }}
    .hero {{
      margin-top: 1.6rem; padding: clamp(1.4rem, 4vw, 3rem);
      background: linear-gradient(135deg, rgba(17, 42, 51, .98), rgba(9, 29, 36, .98));
      border: 1px solid var(--line); border-radius: 26px;
      box-shadow: 0 24px 70px rgba(0,0,0,.28);
    }}
    .hero h1 {{ margin: .45rem 0 .5rem; max-width: 18ch; font-size: clamp(2rem, 6vw, 4.2rem); line-height: 1.02; letter-spacing: -.045em; }}
    .hero p {{ max-width: 72ch; color: var(--muted); }}
    .state {{
      display: inline-flex; align-items: center; gap: .55rem; margin-top: 1.1rem;
      padding: .55rem .8rem; border: 1px solid currentColor; border-radius: 999px;
      font-weight: 800;
    }}
    .state::before {{ content: ""; width: .62rem; height: .62rem; border-radius: 50%; background: currentColor; }}
    .state.observed {{ color: var(--accent); }}
    .state.attention {{ color: var(--amber); }}
    .state.critical {{ color: var(--red); }}
    .metrics {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: .8rem; margin-top: 1.2rem; }}
    .metric {{ padding: 1rem; border: 1px solid var(--line); border-radius: 14px; background: rgba(5, 18, 23, .42); }}
    .metric strong {{ display: block; font-size: 1.65rem; line-height: 1.15; }}
    .metric span {{ color: var(--muted); font-size: .86rem; }}
    nav {{ margin: 1.2rem 0 0; overflow-x: auto; }}
    nav ul {{ display: flex; gap: .55rem; padding: 0; list-style: none; }}
    nav a {{ display: block; padding: .55rem .8rem; border: 1px solid var(--line); border-radius: 999px; text-decoration: none; white-space: nowrap; }}
    main {{ padding-bottom: 4rem; }}
    section {{ margin-top: 1.15rem; padding: clamp(1.2rem, 3vw, 2rem); background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); }}
    .section-head {{ display: flex; justify-content: space-between; align-items: end; gap: 1rem; margin-bottom: 1rem; }}
    h2 {{ margin: 0; font-size: 1.45rem; letter-spacing: -.02em; }}
    h3 {{ margin: 0 0 .3rem; font-size: 1.05rem; }}
    p {{ margin: .35rem 0; }}
    .muted, .section-head p {{ color: var(--muted); }}
    .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; }}
    dl {{ margin: 0; }}
    .facts {{ display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .8rem; }}
    .facts div {{ padding: .85rem; border-radius: 12px; background: var(--panel-2); min-width: 0; }}
    dt {{ color: var(--muted); font-size: .78rem; font-weight: 780; text-transform: uppercase; letter-spacing: .06em; }}
    dd {{ margin: .22rem 0 0; overflow-wrap: anywhere; font-weight: 650; }}
    table {{ width: 100%; border-collapse: collapse; }}
    caption {{ text-align: left; color: var(--muted); padding-bottom: .65rem; }}
    th, td {{ padding: .72rem .45rem; text-align: left; border-bottom: 1px solid var(--line); }}
    td {{ text-align: right; font-variant-numeric: tabular-nums; font-weight: 750; }}
    .limits {{ list-style: none; margin: 0; padding: 0; }}
    .limits li {{ display: flex; justify-content: space-between; gap: 1rem; padding: .72rem 0; border-bottom: 1px solid var(--line); }}
    .limits span {{ color: var(--muted); text-transform: capitalize; }}
    .finding, .posture-item {{ margin-top: .8rem; padding: 1.15rem; border: 1px solid var(--line); border-radius: 15px; background: var(--panel-2); }}
    .finding {{ border-left: 5px solid var(--amber); }}
    .finding.severity-critical, .finding.severity-high {{ border-left-color: var(--red); }}
    .finding.severity-low {{ border-left-color: var(--blue); }}
    .finding-head {{ display: flex; justify-content: space-between; gap: 1rem; align-items: start; }}
    .badge-row {{ display: flex; flex-wrap: wrap; gap: .42rem; margin-top: .55rem; }}
    .badge {{ display: inline-block; padding: .23rem .5rem; border: 1px solid var(--line); border-radius: 999px; color: var(--muted); font-size: .75rem; font-weight: 750; }}
    .finding-grid {{ display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .75rem; margin-top: 1rem; }}
    .evidence {{ padding: .8rem; border-radius: 10px; background: #08181e; overflow-wrap: anywhere; white-space: pre-wrap; font: .88rem/1.5 ui-monospace, SFMono-Regular, Consolas, monospace; }}
    .callout {{ padding: .9rem; margin-top: .85rem; border-radius: 10px; background: rgba(98, 230, 196, .07); border: 1px solid rgba(98, 230, 196, .24); }}
    .empty-state {{ display: flex; gap: 1rem; align-items: start; padding: 1.15rem; border: 1px solid rgba(98, 230, 196, .32); border-radius: 14px; background: rgba(98, 230, 196, .06); }}
    .empty-state.neutral {{ border-color: var(--line); background: var(--panel-2); }}
    .empty-mark {{ display: grid; place-items: center; flex: 0 0 2rem; height: 2rem; border-radius: 50%; background: var(--accent); color: var(--accent-ink); font-weight: 950; }}
    .remediation-list, .limitations {{ margin: .2rem 0 0; padding-left: 1.25rem; }}
    .remediation-list li, .limitations li {{ padding: .35rem 0; }}
    .notice {{ margin-top: 1rem; padding: 1rem; border-left: 4px solid var(--blue); background: rgba(139, 205, 244, .07); }}
    footer {{ padding: 0 0 3rem; color: var(--muted); font-size: .86rem; }}
    code {{ color: #d9f9f0; }}
    @media (max-width: 760px) {{
      .metrics {{ grid-template-columns: repeat(2, 1fr); }}
      .grid-2, .facts, .finding-grid {{ grid-template-columns: 1fr; }}
      .section-head, .finding-head {{ display: block; }}
    }}
    @media (max-width: 420px) {{ .metrics {{ grid-template-columns: 1fr; }} }}
    @media (prefers-reduced-motion: reduce) {{ html {{ scroll-behavior: auto; }} }}
    @media print {{
      :root {{ color-scheme: light; --bg: #fff; --panel: #fff; --panel-2: #f4f7f7; --line: #cad5d7; --text: #102126; --muted: #455e65; }}
      body {{ background: #fff; }} nav, .skip-link {{ display: none; }}
      .hero, section {{ box-shadow: none; break-inside: avoid; }}
    }}
  </style>
</head>
<body>
  <a class="skip-link" href="#contenuto">Vai al contenuto</a>
  <header class="wrap">
    <div class="brand"><span class="brand-mark" aria-hidden="true">AW</span>{_h(PRODUCT_NAME)}</div>
    <div class="hero">
      <div class="eyebrow">Analisi forense locale · privacy first</div>
      <h1>{_h(state_label)}</h1>
      <p>{_h(state_detail)}</p>
      <div class="state {state_class}" role="status">{_h(state_label)}</div>
      <div class="metrics" aria-label="Riepilogo analisi">
        <div class="metric"><strong>{_h(_number(len(findings)))}</strong><span>indicatori</span></div>
        <div class="metric"><strong>{_h(_number(scanned))}</strong><span>artefatti analizzati</span></div>
        <div class="metric"><strong>{_h(_number(rule_count))}</strong><span>regole caricate</span></div>
        <div class="metric"><strong>{_h(_number(len(posture)))}</strong><span>osservazioni di postura</span></div>
      </div>
    </div>
    <nav aria-label="Sezioni del report">
      <ul>
        <li><a href="#ambito">Ambito</a></li>
        <li><a href="#copertura">Copertura</a></li>
        <li><a href="#postura">Postura</a></li>
        <li><a href="#indicatori">Indicatori</a></li>
        <li><a href="#azioni">Azioni</a></li>
        <li><a href="#limiti">Limiti</a></li>
      </ul>
    </nav>
  </header>

  <main id="contenuto" class="wrap">
    <section id="ambito" aria-labelledby="titolo-ambito">
      <div class="section-head">
        <div><div class="eyebrow">01 · Scope</div><h2 id="titolo-ambito">Ambito dell'analisi</h2></div>
        <p>I dati restano nel flusso locale dello scanner.</p>
      </div>
      <dl class="facts">
        <div><dt>Fonte pseudonimizzata</dt><dd>{_h(target)}</dd></div>
        <div><dt>Tipo input</dt><dd>{_h(target_type)}</dd></div>
        <div><dt>Avvio</dt><dd>{_h(started)}</dd></div>
        <div><dt>Completamento</dt><dd>{_h(completed)}</dd></div>
        <div><dt>ID scansione</dt><dd>{_h(scan_id)}</dd></div>
        <div><dt>Schema report</dt><dd>{_h(schema_version)}</dd></div>
        <div><dt>Ruleset SHA-256</dt><dd><code>{_h(ruleset_sha256)}</code></dd></div>
        <div><dt>Rule pack</dt><dd>{_h(pack_ids)}</dd></div>
      </dl>
    </section>

    <section id="copertura" aria-labelledby="titolo-copertura">
      <div class="section-head">
        <div><div class="eyebrow">02 · Coverage</div><h2 id="titolo-copertura">Copertura e budget</h2></div>
        <p>Ciò che non è stato letto non può essere valutato.</p>
      </div>
      <div class="grid-2">
        <table>
          <caption>Artefatti osservati durante questa esecuzione</caption>
          <tbody>{coverage_html}</tbody>
        </table>
        <div>
          <h3>Limiti applicati</h3>
          <ul class="limits">{limit_rows}</ul>
        </div>
      </div>
    </section>

    <section id="postura" aria-labelledby="titolo-postura">
      <div class="section-head">
        <div><div class="eyebrow">03 · Posture</div><h2 id="titolo-postura">Postura di sicurezza</h2></div>
        <p>Configurazioni da confermare sul dispositivo, non diagnosi di infezione.</p>
      </div>
      {posture_html}
    </section>

    <section id="indicatori" aria-labelledby="titolo-indicatori">
      <div class="section-head">
        <div><div class="eyebrow">04 · Findings</div><h2 id="titolo-indicatori">Indicatori ed evidenze</h2></div>
        <p>Confidenza e severità provengono dalla regola e guidano il triage.</p>
      </div>
      {findings_html}
    </section>

    <section id="azioni" aria-labelledby="titolo-azioni">
      <div class="section-head">
        <div><div class="eyebrow">05 · Remediation</div><h2 id="titolo-azioni">Prossimi passi</h2></div>
        <p>Preserva le evidenze prima di modificare il dispositivo.</p>
      </div>
      {remediation_html}
      <div class="notice"><strong>Profilo ad alto rischio?</strong> Non cancellare o ripristinare
      impulsivamente il dispositivo. Conserva il report e valuta assistenza forense qualificata;
      un intervento prematuro può eliminare artefatti utili.</div>
    </section>

    <section id="limiti" aria-labelledby="titolo-limiti">
      <div class="section-head">
        <div><div class="eyebrow">06 · Limitations</div><h2 id="titolo-limiti">Limiti e interpretazione</h2></div>
      </div>
      <ul class="limitations">
        <li>La scansione confronta artefatti disponibili con indicatori e regole noti; non osserva direttamente il dispositivo in tempo reale.</li>
        <li>L'assenza di corrispondenze non esclude spyware sconosciuto, indicatori rimossi, cifrati o assenti dall'input.</li>
        <li>Una corrispondenza non prova da sola una compromissione: contesto, provenienza e possibili falsi positivi richiedono verifica.</li>
        <li>Aggiornamenti delle regole possono cambiare il risultato di una scansione futura sullo stesso insieme di artefatti.</li>
        {warnings_html}
      </ul>
    </section>
  </main>

  <footer class="wrap">
    Generato {_h(generated)} · Report statico, senza JavaScript, telemetria o risorse di rete.
    Condividendolo potresti comunque condividere indicatori sensibili: trattalo come materiale forense.
  </footer>
</body>
</html>
"""


def write_html_report(
    report: Any,
    destination: str | Path,
    *,
    title: str | None = None,
    overwrite: bool = False,
) -> Path:
    """Render and atomically write a standalone HTML dashboard."""

    return _atomic_write(
        destination, render_html_report(report, title=title), overwrite=overwrite
    )


# Short aliases make the module pleasant to use interactively while retaining
# explicit public names in the CLI.
render_html = render_html_report
write_html = write_html_report


def _render_finding(index: int, finding: Mapping[str, Any]) -> str:
    severity = _display(_first(finding, "severity", default="non classificata"))
    severity_class = _css_token(severity)
    title = _display(_first(finding, "rule_name", "title", "rule_id", default="Indicatore"))
    rule_id = _display(_first(finding, "rule_id", default="n/d"))
    confidence = _display(_first(finding, "confidence", default="non dichiarata"))
    indicator_type = _display(
        _first(finding, "evidence_type", "indicator_type", default="non dichiarato")
    )
    source = _finding_source(finding)
    evidence = _display(
        _first(finding, "match", "indicator", "evidence", default="Evidenza non esposta")
    )
    explanation = _display(
        _first(finding, "explanation", default="La corrispondenza richiede verifica contestuale.")
    )
    remediation = _finding_remediation(finding)
    provenance = _finding_provenance(finding)
    return f"""
      <article class="finding severity-{_h(severity_class)}" aria-labelledby="finding-{index}">
        <div class="finding-head">
          <div>
            <div class="eyebrow">Indicatore {index}</div>
            <h3 id="finding-{index}">{_h(title)}</h3>
            <div class="badge-row">
              <span class="badge">Severità: {_h(severity)}</span>
              <span class="badge">Confidenza: {_h(confidence)}</span>
              <span class="badge">Tipo: {_h(indicator_type)}</span>
            </div>
          </div>
          <code>{_h(rule_id)}</code>
        </div>
        <div class="finding-grid">
          <div><dt>Fonte pseudonimizzata</dt><dd>{_h(source)}</dd></div>
          <div><dt>Provenienza regola</dt><dd>{_h(provenance)}</dd></div>
        </div>
        <p><strong>Evidenza osservata</strong></p>
        <div class="evidence">{_h(evidence)}</div>
        <div class="callout"><strong>Interpretazione.</strong> {_h(explanation)}</div>
        <div class="callout"><strong>Azione suggerita.</strong> {_h(remediation)}</div>
      </article>"""


def _render_posture(item: Mapping[str, Any]) -> str:
    title = _display(_first(item, "title", "check_id", default="Controllo di postura"))
    check_id = _display(_first(item, "check_id", default="n/d"))
    severity = _display(_first(item, "severity", default="informativa"))
    status = _display(_first(item, "status", default="da verificare"))
    source = _finding_source(item)
    explanation = _display(
        _first(item, "explanation", default="Controllo da confermare sul dispositivo.")
    )
    recommendation = _display(
        _first(
            item,
            "recommendation",
            "remediation",
            default="Confermare manualmente l'impostazione sul dispositivo.",
        )
    )
    return f"""
      <article class="posture-item">
        <div class="finding-head">
          <div><h3>{_h(title)}</h3><span class="muted">{_h(explanation)}</span></div>
          <code>{_h(check_id)}</code>
        </div>
        <div class="badge-row">
          <span class="badge">Stato: {_h(status)}</span>
          <span class="badge">Priorità: {_h(severity)}</span>
          <span class="badge">Fonte: {_h(source)}</span>
        </div>
        <div class="callout"><strong>Da fare.</strong> {_h(recommendation)}</div>
      </article>"""


def _render_remediation(
    findings: Sequence[Mapping[str, Any]], posture: Sequence[Mapping[str, Any]]
) -> str:
    actions: list[str] = []
    for finding in findings:
        actions.append(_finding_remediation(finding))
    for item in posture:
        actions.append(
            _display(
                _first(
                    item,
                    "recommendation",
                    "remediation",
                    default="Confermare manualmente il controllo di postura.",
                )
            )
        )
    # Stable de-duplication, case-insensitive, makes a long report actionable.
    unique: list[str] = []
    seen: set[str] = set()
    for action in actions:
        key = action.casefold().strip()
        if key and key not in seen:
            seen.add(key)
            unique.append(action)

    if not unique:
        unique = [
            "Conserva il report insieme all'input originale e annota data e provenienza.",
            "Mantieni iOS e le app aggiornati e verifica profili MDM, VPN o certificati inattesi.",
            "Se ricevi una Apple Threat Notification o appartieni a un profilo ad alto rischio, rivolgiti a supporto forense qualificato.",
        ]
    return '<ol class="remediation-list">' + "".join(
        f"<li>{_h(action)}</li>" for action in unique
    ) + "</ol>"


def _finding_remediation(finding: Mapping[str, Any]) -> str:
    direct = _first(finding, "remediation", "recommendation")
    if direct not in (None, ""):
        return _display(direct)
    metadata = _mapping(finding.get("metadata"))
    nested = _first(metadata, "remediation", "recommendation")
    if nested not in (None, ""):
        return _display(nested)
    return "Preserva l'evidenza e sottoponi la corrispondenza a verifica forense contestuale."


def _finding_provenance(finding: Mapping[str, Any]) -> str:
    direct = _first(finding, "provenance", "rule_pack", "rule_source")
    if direct not in (None, ""):
        return _display(direct)
    metadata = _mapping(finding.get("metadata"))
    nested = _first(metadata, "provenance", "rule_pack", "rule_source", "source")
    return _display(nested if nested not in (None, "") else "non dichiarata")


def _finding_source(finding: Mapping[str, Any]) -> str:
    public_ref = _first(finding, "source_ref", "artifact_ref")
    if public_ref not in (None, ""):
        return _display(public_ref)
    raw = _first(finding, "artifact", "artifact_path", "source", default="non disponibile")
    return _privacy_source(raw)


def _privacy_source(value: Any) -> str:
    """Return a useful source label without exposing parent directories."""

    text = _display(value, fallback="non disponibile")
    if text == "non disponibile":
        return text
    normalized = text.replace("\\", "/").rstrip("/")
    looks_like_path = "/" in normalized or (len(normalized) > 2 and normalized[1] == ":")
    if not looks_like_path:
        return text
    leaf = normalized.rsplit("/", 1)[-1] or "input"
    token = sha256(text.encode("utf-8", errors="replace")).hexdigest()[:10]
    return f"{leaf} · ref {token}"


def _records(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if isinstance(value, Mapping):
        return [dict(value)]
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [dict(item) if isinstance(item, Mapping) else {"value": item} for item in value]
    return [{"value": value}]


def _strings(value: Any) -> list[str]:
    if value is None:
        return []
    values = (
        value
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))
        else [value]
    )
    result: list[str] = []
    for item in values:
        if isinstance(item, Mapping):
            code = _display(item.get("code"), fallback="")
            message = _display(item.get("message"), fallback="")
            if message:
                result.append(f"{code}: {message}" if code else message)
            else:
                result.append(_display(item))
        else:
            result.append(_display(item))
    return result


def _mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _first(mapping: Mapping[str, Any], *keys: str, default: Any = None) -> Any:
    for key in keys:
        if key in mapping and mapping[key] not in (None, ""):
            return mapping[key]
    return default


def _display(value: Any, fallback: str = "n/d", *, limit: int = 4000) -> str:
    if value is None or value == "":
        return fallback
    if isinstance(value, bool):
        text = "sì" if value else "no"
    elif isinstance(value, (Mapping, list, tuple, set)):
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    else:
        text = str(value)
    text = " ".join(text.splitlines()).strip()
    text = "".join(
        character
        for character in text
        if unicodedata.category(character) not in {"Cc", "Cf"}
    )
    if not text:
        return fallback
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _number(value: Any) -> str:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return _display(value)
    return f"{number:,}".replace(",", ".")


def _human_bytes(value: Any) -> str:
    try:
        size = max(0.0, float(value))
    except (TypeError, ValueError, OverflowError):
        return _display(value)
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    for unit in units:
        if size < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(size)} {unit}"
            return f"{size:.1f} {unit}".replace(".", ",")
        size /= 1024
    return f"{int(size)} B"


def _css_token(value: str) -> str:
    token = "".join(char.lower() if char.isalnum() else "-" for char in value)
    return token.strip("-") or "unknown"


def _finding_status(count: int) -> str:
    return (
        "1 indicatore noto da approfondire"
        if count == 1
        else f"{_number(count)} indicatori noti da approfondire"
    )


def _report_state(
    data: Mapping[str, Any],
    findings: Sequence[Mapping[str, Any]],
    posture: Sequence[Mapping[str, Any]],
) -> tuple[str, str, str]:
    status = str(data.get("analysis_status", "")).strip().lower()
    coverage_complete = bool(data.get("coverage_complete", False))
    if findings or status == "indicators_found":
        severe = any(
            str(_first(finding, "severity", default="")).lower()
            in {"critical", "critico", "high", "alta", "alto"}
            for finding in findings
        )
        detail = "Le corrispondenze sono segnali di triage, non una prova automatica di compromissione."
        if not coverage_complete:
            detail += " La copertura è parziale: esamina anche avvertenze e limiti."
        return _finding_status(len(findings)), "critical" if severe else "attention", detail
    if posture or status == "review_required":
        detail = (
            "Sono configurazioni o risultati precedenti da contestualizzare; "
            "non dimostrano da soli una compromissione."
        )
        if not coverage_complete:
            detail += " La copertura è parziale: esamina anche avvertenze e limiti."
        return (
            "Osservazioni di postura da verificare",
            "attention",
            detail,
        )
    try:
        rules_loaded = int(data.get("rules_loaded", 0) or 0)
    except (TypeError, ValueError, OverflowError):
        rules_loaded = 0
    if status == "posture_only" or rules_loaded == 0:
        return (
            "Analisi limitata alla postura — IOC non valutati",
            "attention",
            "Nessun rule pack IOC è stato caricato. Questo risultato non esprime un esito sugli spyware noti.",
        )
    if status == "incomplete" or not coverage_complete:
        return (
            "Analisi incompleta o indeterminata",
            "attention",
            "Uno o più artefatti, parser o budget non hanno consentito una valutazione completa. Controlla copertura e avvertenze.",
        )
    return (
        NO_INDICATORS,
        "observed",
        "Il risultato vale esclusivamente per le regole e gli artefatti inclusi in questa analisi.",
    )


def _console_coverage(stats: Mapping[str, Any]) -> str:
    scanned_raw = _first(stats, "artifacts_scanned", "files_scanned", default=0)
    skipped_raw = _first(stats, "artifacts_skipped", "files_skipped", default=0)
    try:
        scanned = int(scanned_raw)
    except (TypeError, ValueError, OverflowError):
        scanned = None
    try:
        skipped = int(skipped_raw)
    except (TypeError, ValueError, OverflowError):
        skipped = None
    scanned_noun = "artefatto analizzato" if scanned == 1 else "artefatti analizzati"
    skipped_noun = "saltato" if skipped == 1 else "saltati"
    return (
        f"Copertura: {_number(scanned_raw)} {scanned_noun}, "
        f"{_number(skipped_raw)} {skipped_noun}"
    )


def _h(value: Any) -> str:
    return escape(_display(value), quote=True)


def _atomic_write(
    destination: str | Path, content: str, *, overwrite: bool = False
) -> Path:
    path = Path(destination).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    parent_before = path.parent.stat()
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary:
            temporary.write(content)
            temporary.flush()
            os.fsync(temporary.fileno())
            temporary_name = temporary.name
        parent_after = path.parent.stat()
        if (parent_before.st_dev, parent_before.st_ino) != (
            parent_after.st_dev,
            parent_after.st_ino,
        ):
            raise OSError("output directory changed during report generation")
        if overwrite:
            os.replace(temporary_name, path)
        else:
            # A hard-link commit is atomic and fails if another process creates
            # the destination after CLI preflight.
            os.link(temporary_name, path)
            os.unlink(temporary_name)
        temporary_name = None
    except OSError:
        if temporary_name:
            try:
                Path(temporary_name).unlink(missing_ok=True)
            except OSError:
                pass
        raise
    return path.resolve()


__all__ = [
    "NO_INDICATORS",
    "PRODUCT_NAME",
    "render_console_report",
    "render_html",
    "render_html_report",
    "report_to_dict",
    "write_html",
    "write_html_report",
    "write_json_report",
]
