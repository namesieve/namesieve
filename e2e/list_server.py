"""A small web server for the list download tests."""

import http.server
import threading
import time


class ListServer:
    """Serve one list on a free port. A test can change the reply."""

    def __init__(self, body: str) -> None:
        """Start to serve the list."""
        self.body = body
        self.status = 200
        self.location = ""
        self.delay = 0.0
        self.requests = 0
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                server.requests += 1
                time.sleep(server.delay)
                data = server.body.encode()
                self.send_response(server.status)
                if server.location:
                    self.send_header("Location", server.location)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args: object) -> None:
                pass

        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.http.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.http.server_port}/list.txt"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def stop(self) -> None:
        """Stop the server."""
        self.http.shutdown()
        self.http.server_close()
