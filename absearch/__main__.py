"""Allow ``python -m absearch`` as an alternative to the console script."""

from .cli import main

if __name__ == "__main__":  # pragma: no cover
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nStopped.")
        raise SystemExit(130) from None
