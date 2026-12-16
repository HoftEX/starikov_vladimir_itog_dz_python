#!/usr/bin/env python3
"""Локальный mock API для VirusTotal и Vulners.

Запуск:
    python mock_services.py

Сервер слушает http://127.0.0.1:8765 и проверяет заголовки авторизации:
    VirusTotal: x-apikey
    Vulners:    X-Api-Key
"""

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VT_DATA = {
    "203.0.113.66": {"malicious": 45, "suspicious": 5, "harmless": 0, "undetected": 10, "reputation": -50, "country": "RU", "as_owner": "Example Hosting"},
    "203.0.113.77": {"malicious": 15, "suspicious": 10, "harmless": 0, "undetected": 35, "reputation": -15, "country": "NL", "as_owner": "Example VPS"},
    "203.0.113.88": {"malicious": 0, "suspicious": 5, "harmless": 0, "undetected": 55, "reputation": -5, "country": "DE", "as_owner": "Example Cloud"},
    "203.0.113.99": {"malicious": 10, "suspicious": 5, "harmless": 0, "undetected": 45, "reputation": -20, "country": "US", "as_owner": "Example VPS"},
    "198.51.100.10": {"malicious": 0, "suspicious": 0, "harmless": 68, "undetected": 0, "reputation": 0, "country": "US", "as_owner": "Example Corp"},
    "198.51.100.20": {"malicious": 0, "suspicious": 0, "harmless": 68, "undetected": 0, "reputation": 0, "country": "US", "as_owner": "Example ISP"},
}
VULNERS_DATA = {
    "Apache Struts": [
        {"id": "CVE-2017-5638", "title": "Apache Struts 2 OGNL RCE", "cvss": {"score": 10.0}, "description": "Remote code execution through a crafted Content-Type header."},
        {"id": "CVE-2018-11776", "title": "Apache Struts 2 namespace OGNL RCE", "cvss": {"score": 9.8}, "description": "Remote code execution via a crafted URL."},
    ],
    "OpenSSL": [
        {"id": "CVE-2022-0778", "title": "OpenSSL infinite loop in BN_mod_sqrt", "cvss": {"score": 9.8}, "description": "Denial of service via a crafted certificate."},
    ],
}


class Handler(BaseHTTPRequestHandler):
    server_version = "ThreatMock/1.0"

    def send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/api/v3/ip_addresses/"):
            if not self.headers.get("x-apikey"):
                self.send_json(401, {"error": {"code": "WrongCredentialsError"}})
                return
            ip = self.path.split("/")[-1]
            data = VT_DATA.get(ip, {"malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 70, "reputation": 0, "country": "??", "as_owner": "Unknown"})
            payload = {
                "data": {
                    "type": "ip_address",
                    "id": ip,
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": data["malicious"],
                            "suspicious": data["suspicious"],
                            "harmless": data["harmless"],
                            "undetected": data["undetected"],
                            "timeout": 0,
                        },
                        "reputation": data["reputation"],
                        "country": data["country"],
                        "as_owner": data["as_owner"],
                    },
                }
            }
            print(f"[mock] VT GET {ip}")
            self.send_json(200, payload)
            return
        self.send_json(404, {"error": {"code": "NotFound"}})

    def do_POST(self):  # noqa: N802
        if not self.path.startswith("/api/v3/search/lucene/"):
            self.send_json(404, {"error": {"code": "NotFound"}})
            return
        if not self.headers.get("X-Api-Key"):
            self.send_json(401, {"error": {"code": "WrongCredentialsError"}})
            return
        length = int(self.headers.get("Content-Length", "0"))
        try:
            request = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self.send_json(400, {"error": {"code": "BadRequest"}})
            return
        query = request.get("query", "")
        match = re.search(r'affectedSoftware\.name:"([^"]+)"', query)
        product = match.group(1) if match else "Unknown"
        vulns = VULNERS_DATA.get(product, [{"id": "CVE-2023-0001", "title": "Example low-risk issue", "cvss": {"score": 5.3}, "description": "Mock result"}])
        print(f"[mock] Vulners POST {product}: {len(vulns)}")
        self.send_json(200, {"result": "OK", "data": {"search": [{"_source": v} for v in vulns]}})

    def log_message(self, fmt, *args):
        pass


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 8765), Handler)
    print("[mock] listening on http://127.0.0.1:8765")
    print("[mock] VT: x-apikey, Vulners: X-Api-Key")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
