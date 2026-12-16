import json, re, time, datetime, os
from http.server import BaseHTTPRequestHandler, HTTPServer

def iso(dt):
    return dt.strftime('%Y-%m-%dT%H:%M:%SZ')

now = datetime.datetime.utcnow()
now = now.replace(microsecond=0)

nodes = [
    ("n1", "Amsterdam #1", "NL", "nl1.buyvpn.example", 443, 42, "xtls-rprx-vision"),
    ("n2", "Amsterdam #2", "NL", "nl2.buyvpn.example", 443, 58, "xtls-rprx-vision"),
    ("n3", "Frankfurt Premium", "DE", "de1.buyvpn.example", 8443, 63, "xtls-rprx-vision"),
    ("n4", "Berlin", "DE", "de2.buyvpn.example", 2053, 71, "xtls-rprx-vision"),
    ("n5", "Helsinki", "FI", "fi1.buyvpn.example", 443, 88, "xtls-rprx-vision"),
    ("n6", "Warsaw", "PL", "pl1.buyvpn.example", 2087, 96, "xtls-rprx-vision"),
    ("n7", "New York", "US", "us1.buyvpn.example", 443, 168, "xtls-rprx-vision"),
    ("n8", "Tokyo", "JP", "jp1.buyvpn.example", 443, 0, "xtls-rprx-vision"),
]

vpn = {"state": "connected", "since": iso(now - datetime.timedelta(minutes=47)), "node_id": "n1",
       "node_name": "Amsterdam #1", "mode": "auto", "external_ip": "185.243.115.84",
       "reconnects": 0, "kill_switch": False, "block_ipv6": True, "tunnel_failures": 0, "error": ""}
settings = {"auto_connect": True, "auto_select": True, "refresh_interval_min": 60,
            "dns_mode": "tunnel", "kill_switch": False, "block_ipv6": True, "mtu": 1400,
            "tun_stack": "system", "log_level": "warn", "diagnostics": False, "selected_node_id": "n1"}
sub = {"configured": True, "masked_url": "https://sub.buyvpn.example/api/v1/client/subscribe?token=***",
       "status": "ok", "error": "", "last_success": iso(now - datetime.timedelta(minutes=13)),
       "last_attempt": iso(now - datetime.timedelta(minutes=13)),
       "next_refresh": iso(now + datetime.timedelta(minutes=47)),
       "node_count": 8, "rejected": 1, "base64": True,
       "expire": iso(now + datetime.timedelta(days=41)), "expired": False,
       "traffic_used": 23622320128, "traffic_total": 107374182400, "refreshing": False}

def update():
    return {"current_version": "0.2.0", "latest_version": "0.3.0", "tag_name": "v0.3.0",
            "release_url": "https://github.com/rwarx/lg-vpn/releases/tag/v0.3.0",
            "status": "available", "available": True,
            "notes": "Новые серверы и ускорение переключения.",
            "checked_at": iso(now - datetime.timedelta(minutes=5)),
            "next_check": iso(now + datetime.timedelta(hours=23)),
            "checking": False, "installing": False, "repo": "rwarx/lg-vpn"}

def status():
    s = {"ok": True, "api_version": 1, "version": "0.2.0", "time": iso(datetime.datetime.utcnow()),
         "busy": False,
         "service": {"running": True, "pid": 4242, "uptime_sec": 5321, "version": "0.2.0",
                     "engine_version": "1.14.9-lgvpn", "engine_pid": 4301, "engine_running": True,
                     "engine_uptime_sec": 4210},
         "vpn": vpn, "subscription": sub, "settings": settings, "notice": "",
         "update": update(),
         "nodes": [], "network": {"iface": "eth0", "gateway": "192.168.1.1",
                                  "lan_cidrs": ["192.168.1.0/24"], "has_ipv6": False,
                                  "policy_ok": True, "tun_present": True, "dns_managed": True,
                                  "has_rollback": True}}
    for nid, name, cc, host, port, lat, flow in nodes:
        s["nodes"].append({"id": nid, "name": name, "country_code": cc, "country_name": cc,
                           "host": host, "port": port, "latency_ms": lat, "alive": lat > 0,
                           "checked": True, "valid": True, "active": vpn["node_id"] == nid,
                           "protocol": "VLESS", "security": "Reality", "transport": "tcp"})
    return s

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-LG-VPN-Token")
        self.send_header("Cache-Control", "no-store")

    def send_json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.cors()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.cors()
        self.end_headers()

    def read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            return json.loads(raw or b"{}")
        except Exception:
            return {}

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/api/healthz":
            return self.send_json({"ok": True})
        if p == "/api/status":
            return self.send_json(status())
        if p == "/api/logs":
            lines = ["2026-02-12 10:14:02 INFO lgvpnd 0.1.0 start, state dir /var/lib/lgvpn",
                     "2026-02-12 10:14:02 INFO engine: sing-box 1.14.9-lgvpn",
                     "2026-02-12 10:14:03 INFO подписка: 8 серверов, отклонено 1, base64=true",
                     "2026-02-12 10:14:04 INFO выбран сервер Amsterdam #1 (NL)",
                     "2026-02-12 10:14:05 INFO engine: запущен pid=4301",
                     "2026-02-12 10:14:06 INFO api: слушаю 127.0.0.1:8787",
                     "2026-02-12 10:15:12 WARN watchdog: проверка туннеля не прошла (1): timeout"]
            return self.send_json({"ok": True, "which": "service", "lines": lines})
        self.send_json({"ok": False, "error": "not found"}, 404)

    def do_POST(self):
        p = self.path.split("?")[0]
        body = self.read_body()
        if p in ("/api/connect", "/api/reconnect"):
            vpn["state"] = "connected"
            vpn["node_name"] = next((n[1] for n in nodes if n[0] == vpn["node_id"]), "Amsterdam #1")
            vpn["since"] = iso(datetime.datetime.utcnow())
            return self.send_json({"ok": True})
        if p == "/api/disconnect":
            vpn["state"] = "disconnected"
            vpn["external_ip"] = ""
            return self.send_json({"ok": True})
        if p == "/api/select":
            settings["auto_select"] = body.get("mode") == "auto"
            if body.get("node_id"):
                settings["selected_node_id"] = body["node_id"]
                vpn["node_id"] = body["node_id"]
            return self.send_json({"ok": True})
        if p == "/api/settings":
            for k, v in body.items():
                settings[k] = v
            return self.send_json({"ok": True, "settings": settings})
        if p == "/api/probe":
            return self.send_json({"ok": True, "accepted": True})
        if p == "/api/refresh":
            return self.send_json({"ok": True})
        if p == "/api/subscription":
            sub["configured"] = bool(body.get("url"))
            return self.send_json({"ok": True})
        if p == "/api/update/check":
            u = update()
            u["status"] = "up_to_date"
            u["available"] = False
            u["latest_version"] = "0.2.0"
            u["tag_name"] = "v0.2.0"
            u["checked_at"] = iso(datetime.datetime.utcnow())
            return self.send_json({"ok": True, "update": u})
        if p == "/api/update/install":
            return self.send_json({"ok": True, "accepted": True, "update": update()})
        if p == "/api/diagnostics":
            act = body.get("action")
            if act == "external_ip":
                return self.send_json({"ok": True, "ip": "185.243.115.84"})
            if act == "internet":
                return self.send_json({"ok": True, "internet": True})
            return self.send_json({"ok": True})
        self.send_json({"ok": False, "error": "not found"}, 404)

    def do_DELETE(self):
        sub["configured"] = False
        return self.send_json({"ok": True})

if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8787), H).serve_forever()
