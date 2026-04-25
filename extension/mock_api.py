"""
Mock FraudLens API — no dependencies, Python stdlib only.
Run: python extension/mock_api.py
Listens on http://localhost:8000
"""
import json
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

MOCK_RESPONSE = {
    "url": "https://apple-support-payments.xyz",
    "risk_score": 84,
    "risk_level": "HIGH",
    "signals": {
        "semantic_similarity":  0.91,
        "domain_age_days":      0.95,
        "whois_registrar_risk": 0.80,
        "tls_cert_age_days":    0.90,
        "url_fuzzy_hash_score": 0.74,
        "redirect_chain_depth": 0.60,
        "domain_entropy":       0.82
    },
    "explanation": "Le site imite Apple mais le domaine a 3 jours, utilise un registrar anonyme, et son nom présente une entropie élevée.",
    "processing_ms": 420
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(f"  {self.address_string()} — {fmt % args}")

    def send_json(self, data, status=200):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
        self.end_headers()

    def do_GET(self):
        if self.path == "/health":
            self.send_json({"status": "ok", "qdrant": "ok", "corpus_size": 42})
        else:
            self.send_json({"detail": "Not found"}, 404)

    def do_POST(self):
        if self.path == "/analyze":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)
            try:
                req = json.loads(body)
                url = req.get("url", "")
            except Exception:
                url = ""
            resp = dict(MOCK_RESPONSE)
            resp["url"] = url
            time.sleep(0.3)  # simulate processing
            self.send_json(resp)
        else:
            self.send_json({"detail": "Not found"}, 404)


if __name__ == "__main__":
    server = HTTPServer(("localhost", 8000), Handler)
    print("FraudLens mock API running at http://localhost:8000")
    print("Press Ctrl+C to stop.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
