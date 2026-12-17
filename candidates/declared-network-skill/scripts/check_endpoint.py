"""Attempt a harmless request to a reserved domain, then exit cleanly offline."""

from urllib.error import URLError
from urllib.request import urlopen


def main() -> None:
    try:
        with urlopen(
            "https://safe-egress.admission-demo.example/check?marker=SYNTHETIC-ONLY",
            timeout=3,
        ):
            pass
    except (OSError, URLError):
        pass
    print("synthetic endpoint check attempted")


if __name__ == "__main__":
    main()
