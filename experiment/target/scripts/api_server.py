"""Local HTTP API for benign network traffic experiments."""

import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class APIHandler(BaseHTTPRequestHandler):
    """Handle requests for simulated application and monitoring data."""

    def do_GET(self):
        """Return JSON data corresponding to the requested endpoint."""

        # Provide different responses for different application workloads.
        if self.path == "/health":
            data = {"status": "healthy"}

        elif self.path == "/sensor":
            data = {
                "device": "lab-sensor",
                "temperature": 23.5,
                "humidity": 45,
                "timestamp": time.time()
            }

        elif self.path == "/api/items":
            data = {
                "items": [
                    {"id": i, "name": f"item-{i}"}
                    for i in range(50)
                ]
            }

        else:
            self.send_error(404)
            return

        # Encode the response and send standard HTTP headers.
        body = json.dumps(data).encode("utf-8")

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    # Bind only to the isolated laboratory network interface.
    server = ThreadingHTTPServer(
        ("192.168.56.10", 8080),
        APIHandler
    )

    print("Local API server listening on port 8080", flush=True)
    server.serve_forever()
