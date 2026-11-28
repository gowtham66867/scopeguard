#!/usr/bin/env python3
"""Intentionally small local demo target for the Scopeguard prototype."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs


class Demo(BaseHTTPRequestHandler):
    def do_GET(self):
        u=urlparse(self.path)
        if u.path=="/openapi.json":
            data={"openapi":"3.0.0","info":{"title":"Scopeguard Demo","version":"1"},"paths":{
                "/health":{"get":{"operationId":"health","summary":"Unauthenticated health endpoint","responses":{"200":{"description":"ok"}}}},
                "/search":{"get":{"operationId":"search","summary":"Search and reflect q","parameters":[{"name":"q","in":"query","schema":{"type":"string"}}],"responses":{"200":{"description":"results"}}}},
                "/profile":{"get":{"operationId":"profile","summary":"Authenticated sample route","security":[{"demoAuth":[]}],"responses":{"200":{"description":"profile"}}}}
            },"components":{"securitySchemes":{"demoAuth":{"type":"http","scheme":"bearer"}}}}
            raw=json.dumps(data).encode(); self.send_response(200); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(raw))); self.end_headers(); self.wfile.write(raw); return
        if u.path=="/health":
            self.reply(200,"ok"); return
        if u.path=="/search":
            q=parse_qs(u.query).get("q",[""])[0]
            # Deliberately vulnerable demo behavior: reflects query text as plain text.
            self.reply(200,"Search query: "+q); return
        if u.path=="/profile":
            if self.headers.get("Authorization")=="Bearer demo": self.reply(200,"Demo profile")
            else: self.reply(401,"Unauthorized")
            return
        self.reply(404,"Not found")

    def reply(self,status,text):
        body=text.encode(); self.send_response(status); self.send_header("Content-Type","text/plain; charset=utf-8"); self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)

    def log_message(self,fmt,*args): print("demo",fmt%args)


if __name__=="__main__":
    port=int(os.environ.get("DEMO_PORT","8790"))
    print("Demo target running at http://127.0.0.1:%d"%port)
    HTTPServer(("127.0.0.1",port),Demo).serve_forever()
