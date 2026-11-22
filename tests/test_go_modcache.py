"""Go modules from module-cache source paths (binaries without a build-info module list)."""

from __future__ import annotations

from types import SimpleNamespace

from firmbom.analyze.detectors.binary_meta import _go_paths, _go_unescape


class _Facts:
    def __init__(self, strings):
        self._s = strings

    def strings(self, node):
        return list(enumerate(self._s))


def test_unescape():
    assert _go_unescape("github.com/!azure/go-amqp") == "github.com/Azure/go-amqp"


def test_modcache_paths():
    facts = _Facts([
        "/home/ci/go/pkg/mod/github.com/gorilla/mux@v1.8.0/mux.go",
        "/home/ci/go/pkg/mod/github.com/gorilla/mux@v1.8.0/route.go",
        "/root/go/pkg/mod/golang.org/x/net@v0.17.0/http2/frame.go",
        "/root/go/pkg/mod/github.com/!burnt!sushi/toml@v1.3.2/decode.go",
        "/usr/local/go/src/net/http/server.go",
        "go.uber.org/zap@v1.26.0/logger.go",
        "see https://example.com/x@v1.0.0/ for details",
        "/root/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.21.0.linux-amd64/src/fmt/print.go",
    ])
    node = SimpleNamespace(path="/usr/bin/agent")
    got = {(c.namespace, c.name, c.version) for c in _go_paths(facts, node, ["/usr/bin/agent"])}
    assert got == {("github.com/gorilla", "mux", "v1.8.0"), ("golang.org/x", "net", "v0.17.0"),
                   ("github.com/BurntSushi", "toml", "v1.3.2"), ("go.uber.org", "zap", "v1.26.0")}
