"""Command-line interface for the local Antiware iOS scanner."""

from __future__ import annotations

import argparse
from dataclasses import replace
import math
from pathlib import Path
import sys
from typing import Sequence, TextIO
import unicodedata

from .models import ScanLimits
from .reporting import render_console_report, write_html_report, write_json_report
from .rules import RuleLoadError, load_rules
from .scanner import scan_path


EXIT_OK = 0
EXIT_INTERNAL_ERROR = 1
EXIT_INVALID_INPUT = 2
MIB = 1024 * 1024


class CLIError(ValueError):
    """A safe, actionable error that may be shown without a traceback."""


def build_parser() -> argparse.ArgumentParser:
    """Create the public argument parser."""

    parser = argparse.ArgumentParser(
        prog="antiware-ios",
        description=(
            "Analizza localmente backup ed esportazioni diagnostiche iOS usando "
            "regole IOC spiegabili. Nessun dato viene inviato in rete."
        ),
        epilog=(
            "Un risultato senza corrispondenze significa soltanto che nessun "
            "indicatore noto è stato rilevato negli artefatti analizzati."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser(
        "scan",
        help="analizza un file, una directory o un archivio supportato",
        description=(
            "Esegue una scansione locale e produce un riepilogo prudente. "
            "I finding sono segnali di triage, non verdetti automatici."
        ),
    )
    scan.add_argument("target", metavar="TARGET", help="input da analizzare")
    scan.add_argument(
        "--rules",
        dest="rule_paths",
        action="append",
        default=[],
        metavar="FILE",
        help="rule pack JSON/STIX; opzione ripetibile",
    )
    scan.add_argument("--json", dest="json_path", metavar="PATH", help="scrive il report JSON")
    scan.add_argument(
        "--html", dest="html_path", metavar="PATH", help="scrive il dashboard HTML offline"
    )
    scan.add_argument(
        "--no-posture",
        action="store_true",
        help="disattiva i controlli di postura difensiva",
    )
    scan.add_argument(
        "--posture-only",
        action="store_true",
        help="consente una revisione di postura esplicita senza rule pack IOC",
    )
    scan.add_argument(
        "--include-paths",
        action="store_true",
        help="include percorsi forensi nei report (possono contenere dati personali)",
    )
    scan.add_argument(
        "--force",
        action="store_true",
        help="sovrascrive file di report esistenti (mai l'input)",
    )
    scan.add_argument(
        "--max-file-mib",
        type=_positive_number,
        metavar="MIB",
        help="massimo numero di MiB letti per singolo artefatto",
    )
    scan.add_argument(
        "--max-total-mib",
        type=_positive_number,
        metavar="MIB",
        help="massimo numero complessivo di MiB letti",
    )
    scan.add_argument(
        "--max-files",
        type=_positive_integer,
        metavar="N",
        help="massimo numero di artefatti analizzati",
    )
    scan.set_defaults(handler=_run_scan)

    validate = subparsers.add_parser(
        "validate-rules",
        help="convalida uno o più rule pack senza eseguire una scansione",
    )
    validate.add_argument("rule_paths", nargs="+", metavar="FILE")
    validate.set_defaults(handler=_run_validate_rules)
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Run the CLI and return a process exit code.

    Exit ``0`` means the requested operation completed, including scans that
    contain findings.  Exit ``2`` means invalid input, invalid rules or a scan
    failure.  Exit ``1`` is reserved for an unexpected implementation error.
    """

    output = stdout or sys.stdout
    errors = stderr or sys.stderr
    parser = build_parser()
    try:
        arguments = parser.parse_args(argv)
        return int(arguments.handler(arguments, output=output, errors=errors))
    except (CLIError, RuleLoadError, OSError, ValueError) as exc:
        print(f"Errore: {_safe_error(exc)}", file=errors)
        return EXIT_INVALID_INPUT
    except KeyboardInterrupt:
        print("Operazione interrotta.", file=errors)
        return EXIT_INVALID_INPUT
    except Exception as exc:  # pragma: no cover - defensive CLI boundary
        print(
            f"Errore interno inatteso ({type(exc).__name__}). "
            "Riprova e conserva l'input per la diagnosi.",
            file=errors,
        )
        return EXIT_INTERNAL_ERROR


def _run_scan(arguments: argparse.Namespace, *, output: TextIO, errors: TextIO) -> int:
    target = Path(arguments.target).expanduser()
    if not target.exists():
        raise CLIError(f"input non trovato: {target}")
    if not (target.is_file() or target.is_dir()):
        raise CLIError(f"input non supportato: {target}")

    rule_paths = tuple(Path(item).expanduser() for item in arguments.rule_paths)
    for rule_path in rule_paths:
        if not rule_path.is_file():
            raise CLIError(f"rule pack non trovato o non leggibile come file: {rule_path}")
    if not rule_paths and not arguments.posture_only:
        raise CLIError(
            "specifica almeno un --rules oppure usa esplicitamente --posture-only"
        )
    if rule_paths and arguments.posture_only:
        raise CLIError("--posture-only non è compatibile con --rules")
    if arguments.posture_only and arguments.no_posture:
        raise CLIError("--posture-only non è compatibile con --no-posture")

    json_path = _optional_path(arguments.json_path)
    html_path = _optional_path(arguments.html_path)
    _validate_destinations(
        target, json_path, html_path, allow_overwrite=arguments.force
    )

    limits = _build_limits(arguments)
    try:
        report = scan_path(
            target,
            rule_paths=rule_paths,
            include_posture=not arguments.no_posture,
            limits=limits,
            include_paths=arguments.include_paths,
        )
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:
        raise CLIError(f"scansione non completata: {_safe_error(exc)}") from exc

    print(render_console_report(report), file=output)
    if json_path is not None:
        written = write_json_report(report, json_path, overwrite=arguments.force)
        print(f"Report JSON: {written}", file=output)
    if html_path is not None:
        written = write_html_report(report, html_path, overwrite=arguments.force)
        print(f"Dashboard HTML offline: {written}", file=output)
    return EXIT_OK


def _run_validate_rules(
    arguments: argparse.Namespace, *, output: TextIO, errors: TextIO
) -> int:
    del errors  # Signature shared with command handlers; validation is all-or-nothing.
    paths = tuple(Path(item).expanduser() for item in arguments.rule_paths)
    for path in paths:
        if not path.is_file():
            raise CLIError(f"rule pack non trovato o non leggibile come file: {path}")
    rule_set = load_rules(paths)
    count = _rule_count(rule_set)
    noun = "regola valida" if count == 1 else "regole valide"
    source_noun = "file" if len(paths) == 1 else "file"
    print(f"OK: {count} {noun} in {len(paths)} {source_noun}.", file=output)
    return EXIT_OK


def _build_limits(arguments: argparse.Namespace) -> ScanLimits:
    defaults = ScanLimits()
    changes: dict[str, int] = {}
    if arguments.max_file_mib is not None:
        changes["max_file_bytes"] = _mib_to_bytes(arguments.max_file_mib)
    if arguments.max_total_mib is not None:
        changes["max_total_bytes"] = _mib_to_bytes(arguments.max_total_mib)
    if arguments.max_files is not None:
        changes["max_files"] = arguments.max_files
    return replace(defaults, **changes)


def _validate_destinations(
    target: Path,
    json_path: Path | None,
    html_path: Path | None,
    *,
    allow_overwrite: bool = False,
) -> None:
    destinations = [path for path in (json_path, html_path) if path is not None]
    if len(destinations) == 2 and _same_path(destinations[0], destinations[1]):
        raise CLIError("--json e --html devono indicare file diversi")
    if target.is_file():
        for destination in destinations:
            if _same_path(target, destination):
                raise CLIError("un report di output non può sovrascrivere l'input")
    elif target.is_dir():
        target_root = target.resolve()
        for destination in destinations:
            try:
                destination.resolve().relative_to(target_root)
            except ValueError:
                continue
            raise CLIError(
                "un report non può essere scritto dentro la directory di evidenza"
            )
    for destination in destinations:
        if destination.exists() and destination.is_dir():
            raise CLIError(f"il percorso di output è una directory: {destination}")
        if destination.exists() and not allow_overwrite:
            raise CLIError(
                f"il report esiste già: {destination}; usa --force per sostituirlo"
            )


def _same_path(left: Path, right: Path) -> bool:
    try:
        return left.resolve() == right.resolve()
    except OSError:
        return left.absolute() == right.absolute()


def _optional_path(value: str | None) -> Path | None:
    if value is None:
        return None
    if value.strip() in {"", "-"}:
        raise CLIError("specifica un percorso di file esplicito per il report")
    return Path(value).expanduser()


def _positive_number(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("deve essere un numero") from exc
    if not math.isfinite(parsed) or parsed <= 0:
        raise argparse.ArgumentTypeError("deve essere un numero finito maggiore di zero")
    return parsed


def _positive_integer(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("deve essere un intero") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("deve essere maggiore di zero")
    return parsed


def _mib_to_bytes(value: float) -> int:
    result = value * MIB
    if result > sys.maxsize:
        raise CLIError("il limite MiB richiesto è troppo grande")
    return max(1, int(result))


def _rule_count(rule_set: object) -> int:
    try:
        return len(rule_set)  # type: ignore[arg-type]
    except TypeError:
        rules = getattr(rule_set, "rules", None)
        if rules is None:
            raise CLIError("il loader non ha restituito un insieme di regole valido")
        return len(rules)


def _safe_error(exc: BaseException) -> str:
    message = " ".join(str(exc).splitlines()).strip()
    message = "".join(
        character
        for character in message
        if unicodedata.category(character) not in {"Cc", "Cf"}
    )
    return message[:500] if message else type(exc).__name__


__all__ = [
    "EXIT_INTERNAL_ERROR",
    "EXIT_INVALID_INPUT",
    "EXIT_OK",
    "build_parser",
    "main",
]
