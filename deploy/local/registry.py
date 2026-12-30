#!/usr/bin/env python3
"""通し確認だけに使う小さな OCI レジストリ。127.0.0.1 で待ち受け、中身はメモリーに持つ。

使い方: registry.py ポート OCIアーカイブ名前=ファイル ...
起動すると、入れたイメージの「名前 sha256」を1行ずつ出す。
"""
import hashlib, json, sys, tarfile, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

blobs, manifests, uploads = {}, {}, {}


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def put_manifest(name, ref, data, media):
    manifests[(name, ref)] = manifests[(name, digest(data))] = (data, media)


def load(name, path):
    with tarfile.open(path) as tar:
        def read(d):
            return tar.extractfile("blobs/" + d.replace(":", "/")).read()
        entry = json.load(tar.extractfile("index.json"))["manifests"][0]
        data = read(entry["digest"])
        manifest = json.loads(data)
        for part in [manifest["config"], *manifest["layers"]]:
            blobs[part["digest"]] = read(part["digest"])
        put_manifest(name, "latest", data, entry["mediaType"])
        return digest(data)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def reply(self, status, body=b"", headers=()):
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def body(self):
        if self.headers.get("Transfer-Encoding") == "chunked":
            data = b""
            while size := int(self.rfile.readline().split(b";")[0], 16):
                data += self.rfile.read(size)
                self.rfile.readline()
            self.rfile.readline()
            return data
        return self.rfile.read(int(self.headers.get("Content-Length", 0)))

    def route(self):
        path = urlparse(self.path).path
        for kind in ("/manifests/", "/blobs/uploads/", "/blobs/"):
            if path.startswith("/v2/") and kind in path:
                name, ref = path[4:].split(kind, 1)
                return kind, name, ref
        return None, None, None

    def do_GET(self):
        kind, name, ref = self.route()
        if urlparse(self.path).path == "/v2/":
            self.reply(200)
        elif kind == "/manifests/" and (name, ref) in manifests:
            data, media = manifests[(name, ref)]
            self.reply(200, data, [("Content-Type", media), ("Docker-Content-Digest", digest(data))])
        elif kind == "/blobs/" and ref in blobs:
            self.reply(200, blobs[ref], [("Content-Type", "application/octet-stream"),
                                         ("Docker-Content-Digest", ref)])
        else:
            self.reply(404, b'{"errors":[{"code":"MANIFEST_UNKNOWN","message":"not found"}]}',
                       [("Content-Type", "application/json")])

    do_HEAD = do_GET

    def do_POST(self):
        kind, name, _ = self.route()
        data = self.body()
        query = parse_qs(urlparse(self.path).query)
        if kind != "/blobs/uploads/":
            self.reply(404)
        elif "digest" in query:
            blobs[query["digest"][0]] = data
            self.reply(201, headers=[("Location", f"/v2/{name}/blobs/{query['digest'][0]}")])
        else:
            upload = uuid.uuid4().hex
            uploads[upload] = b""
            self.reply(202, headers=[("Location", f"/v2/{name}/blobs/uploads/{upload}"), ("Range", "0-0")])

    def do_PATCH(self):
        _, name, upload = self.route()
        uploads[upload] += self.body()
        self.reply(202, headers=[("Location", f"/v2/{name}/blobs/uploads/{upload}"),
                                 ("Range", f"0-{len(uploads[upload]) - 1}")])

    def do_PUT(self):
        kind, name, ref = self.route()
        data = self.body()
        if kind == "/manifests/":
            put_manifest(name, ref, data, self.headers.get("Content-Type"))
            self.reply(201, headers=[("Docker-Content-Digest", digest(data))])
        else:
            wanted = parse_qs(urlparse(self.path).query)["digest"][0]
            content = uploads.pop(ref, b"") + data
            if digest(content) != wanted:
                self.reply(400)
                return
            blobs[wanted] = content
            self.reply(201, headers=[("Location", f"/v2/{name}/blobs/{wanted}")])


if __name__ == "__main__":
    for argument in sys.argv[2:]:
        name, path = argument.split("=", 1)
        print(name, load(name, path), flush=True)
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
