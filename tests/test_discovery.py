"""Unit tests for discovery parsers (no network)."""
import json
import os
import tempfile

from apipentest.discovery import openapi as openapi_mod
from apipentest.discovery import postman as postman_mod
from apipentest.discovery import traffic as traffic_mod

SPEC = {
    "openapi": "3.0.0",
    "paths": {
        "/api/users/{id}": {
            "get": {
                "parameters": [
                    {"name": "id", "in": "path",
                     "schema": {"type": "integer"}},
                    {"name": "verbose", "in": "query",
                     "schema": {"type": "boolean"}},
                ],
                "security": [{"bearerAuth": []}],
            },
            "put": {
                "requestBody": {
                    "content": {"application/json": {
                        "schema": {"type": "object",
                                   "properties": {
                                       "email": {"type": "string"},
                                       "role": {"type": "string"}}}}}
                }
            },
        }
    },
}


def test_parse_openapi():
    eps = openapi_mod.parse_openapi(SPEC)
    by_key = {e.key(): e for e in eps}
    assert "GET /api/users/1" in by_key
    get_ep = by_key["GET /api/users/1"]
    assert get_ep.auth_required is True
    assert get_ep.query_params.get("verbose") is True
    put_ep = by_key["PUT /api/users/1"]
    assert isinstance(put_ep.body, dict)
    assert put_ep.body.get("role") == "test"


def test_parse_postman():
    col = {"info": {"name": "t"}, "item": [
        {"name": "get user",
         "request": {"method": "GET",
                      "url": "http://x/api/users/1?verbose=true",
                      "header": [{"key": "X-A", "value": "b"}]}},
        {"name": "folder", "item": [
            {"name": "upd",
             "request": {"method": "PUT", "url": "http://x/api/users/1",
                         "body": {"mode": "raw",
                                  "raw": json.dumps({"role": "admin"})}}},
        ]},
    ]}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(col, fh)
        path = fh.name
    try:
        eps = postman_mod.parse_postman_collection(path)
    finally:
        os.unlink(path)
    by_key = {e.key(): e for e in eps}
    assert "GET /api/users/1" in by_key
    assert by_key["PUT /api/users/1"].body == {"role": "admin"}


def test_parse_raw_http():
    raw = ("POST /api/login HTTP/1.1\r\nHost: x\r\n"
           "Content-Type: application/json\r\n\r\n"
           '{"username":"a","password":"b"}')
    eps = traffic_mod.parse_raw_http(raw)
    assert len(eps) == 1
    assert eps[0].method == "POST"
    assert eps[0].path == "/api/login"
    assert eps[0].body == {"username": "a", "password": "b"}


def test_parse_curl():
    eps = traffic_mod.parse_curl(
        "curl -X POST http://x/api/login -H 'Content-Type: application/json' "
        "-d '{\"u\":\"a\"}'")
    assert len(eps) == 1
    assert eps[0].method == "POST"
    assert eps[0].body == {"u": "a"}


def test_parse_har():
    har = {"log": {"entries": [
        {"request": {"method": "GET", "url": "http://x/api/users/1?x=1",
                     "queryString": [{"name": "x", "value": "1"}],
                     "headers": [], "postData": {}}}
    ]}}
    with tempfile.NamedTemporaryFile("w", suffix=".har", delete=False) as fh:
        json.dump(har, fh)
        path = fh.name
    try:
        eps = traffic_mod.parse_har(path)
    finally:
        os.unlink(path)
    assert eps[0].key() == "GET /api/users/1"
    assert eps[0].query_params == {"x": "1"}
