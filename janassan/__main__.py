"""Allow ``python -m janassan``."""

import sys

from janassan.cli import main

if __name__ == "__main__":
    sys.exit(main())
