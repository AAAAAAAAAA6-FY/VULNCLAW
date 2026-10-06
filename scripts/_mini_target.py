"""最小靶标：3 个静态端点，无 JS、无表单、无参数。

只为让端到端验证能在有限时间内跑到"报告落盘"那一刻。
刻意做得**极小**——我们要验的是"报告里有没有那个字段"，
不是"扫完整个流程"（前两次失败正是用完整扫描去验一个字段）。
"""
from http.server import BaseHTTPRequestHandler, HTTPServer

PAGES = {
    "/": b"<html><body><h1>mini</h1></body></html>",
    "/index.html": b"<html><body><h1>mini</h1></body></html>",
    "/robots.txt": b"User-agent: *\nDisallow:\n",
}


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = PAGES.get(self.path.split("?")[0])
        if body is None:
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"nope")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 18997), H).serve_forever()