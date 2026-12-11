"""Process entry point compatible with ``python -I``.

Isolated mode (``-I``) implies ``-P``, so neither the current working
directory nor this script's directory is added to ``sys.path`` automatically.
The workbench only trusts its own package directory, so we insert that
explicitly before importing the server. Uploaded captures live elsewhere and
are never placed on the import path.
"""

import os
import sys

APP_DIR = os.path.dirname(os.path.abspath(__file__))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

from h2c.server import main  # noqa: E402

if __name__ == "__main__":
    main()
