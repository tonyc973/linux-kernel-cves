"""A small web page for the agent, which shows every step it takes while it answers.

    python server.py        then open http://localhost:8000

Only the Python standard library is used. The page asks GET /ask?q=<question>, and the server answers with
Server-Sent Events: one `data: {...}` line per step of agent.ask (model call, tool call, tool result, answer),
sent as soon as the step happens, so the page shows the work live instead of waiting for the end.
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from dotenv import load_dotenv
from openai import OpenAI

import agent

PORT = 8000
PAGE = Path("web/index.html")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(PAGE.read_bytes())
        elif url.path == "/ask":
            self.stream_answer(parse_qs(url.query).get("q", [""])[0])
        else:
            self.send_error(404)

    def stream_answer(self, question):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        try:
            for event in agent.ask(CLIENT, CVES, question):
                self.send_event(event)
        except Exception as error:  # e.g. no API key or no credit: show it on the page instead of hanging
            self.send_event({"type": "error", "text": str(error)})

    def send_event(self, event):
        self.wfile.write(f"data: {json.dumps(event)}\n\n".encode())  # the SSE format: "data: ..." + blank line
        self.wfile.flush()  # send it now, not when the answer is finished


if __name__ == "__main__":
    load_dotenv()  # reads OPENAI_API_KEY from the .env file
    CLIENT = OpenAI(max_retries=5)
    CVES = agent.load_cves()  # read once at start; restart the server to see new labels
    print(f"{len(CVES)} CVEs loaded. Open http://localhost:{PORT}")
    ThreadingHTTPServer(("localhost", PORT), Handler).serve_forever()
