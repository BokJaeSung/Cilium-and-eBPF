"""server.py <이름> <포트> — 접속마다 자기 이름을 돌려주는 HTTP 서버"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAME = sys.argv[1].encode() + b"\n"


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(NAME)))
        self.end_headers()
        self.wfile.write(NAME)

    def log_message(self, *a):
        pass


ThreadingHTTPServer(("", int(sys.argv[2])), H).serve_forever()
