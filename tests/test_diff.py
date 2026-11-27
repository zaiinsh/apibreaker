"""Unit tests for the diff engine."""
from apipentest.core.diff import (
    body_similarity, find_sensitive_fields, find_error_disclosure,
    extract_ids_from_path, mutate_id, flatten_json, json_field_set,
)


def test_body_similarity_identical():
    assert body_similarity("abc", "abc") == 1.0


def test_body_similarity_different():
    assert body_similarity("aaaa", "zzzz") < 0.3


def test_body_similarity_empty():
    assert body_similarity("", "") == 1.0
    assert body_similarity("", "x") == 0.0


def test_sensitive_fields():
    text = '{"username":"a","password_hash":"abc","ssn":"1-2-3","api_key":"k"}'
    found = find_sensitive_fields(text)
    assert "password hash" in found
    assert "SSN" in found
    assert "API key" in found


def test_sensitive_fields_clean():
    assert find_sensitive_fields('{"id":1,"name":"bob"}') == []


def test_error_disclosure():
    assert "python traceback" in find_error_disclosure(
        "Traceback (most recent call last):\n  File x")
    assert find_error_disclosure('{"ok": true}') == []


def test_extract_ids():
    segs = extract_ids_from_path("/api/users/123/orders")
    assert ("123", "numeric") in segs
    segs = extract_ids_from_path("/api/users/550e8400-e29b-41d4-a716-446655440000")
    assert segs[0][1] == "uuid"


def test_mutate_id():
    assert mutate_id("41", "numeric") == "42"
    assert mutate_id("550e8400-e29b-41d4-a716-446655440000", "uuid") != \
        "550e8400-e29b-41d4-a716-446655440000"


def test_flatten_json():
    flat = flatten_json({"a": {"b": 1}, "c": [1, 2]})
    assert flat["a.b"] == 1
    assert "c.0" in json_field_set({"c": [1, 2]})
