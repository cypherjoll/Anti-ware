"""Allow ``python -m antiware_ios`` to invoke the CLI."""

from .cli import main


if __name__ == "__main__":  # pragma: no branch
    raise SystemExit(main())
