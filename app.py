import os
import sys

from spyglass import create_app
from spyglass.config import ProxyConfigurationError

try:
    app = create_app()
except ProxyConfigurationError as exc:
    # Routing is a deliberate choice: a bad value must stop the server with a
    # readable message rather than fall back to a direct connection.
    print(f"Spyglass-Crimson: proxy configuration error - {exc}", file=sys.stderr)
    raise SystemExit(2)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="127.0.0.1", port=port)
