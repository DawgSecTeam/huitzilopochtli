"""Focused regressions for request framing and malformed metadata."""
from io import BytesIO

import pytest

from engine.server import Handler


def _handler(headers, body=b""):
    handler = object.__new__(Handler)
    handler.headers = headers
    handler.rfile = BytesIO(body)
    return handler


@pytest.mark.parametrize("method", ["_read_form", "_read_form_lists", "_read_json_body"])
@pytest.mark.parametrize("content_length", ["not-a-number", "1, 2", "1.5"])
def test_malformed_content_length_is_a_value_error(method, content_length):
    handler = _handler({"Content-Length": content_length})
    with pytest.raises(ValueError, match="Content-Length"):
        getattr(handler, method)()


@pytest.mark.parametrize("method", ["_read_form", "_read_form_lists", "_read_json_body"])
def test_unsupported_chunked_framing_is_rejected(method):
    handler = _handler({"Transfer-Encoding": "chunked"})
    with pytest.raises(ValueError, match="Transfer-Encoding"):
        getattr(handler, method)()


def test_form_reader_still_reads_an_ordered_content_length():
    handler = _handler({
        "Content-Length": "3",
        "Content-Type": "application/x-www-form-urlencoded",
    }, b"a=1")
    assert handler._read_form() == {"a": "1"}


def test_json_form_reader_rejects_non_finite_json_constants():
    handler = _handler({
        "Content-Length": "3",
        "Content-Type": "application/json",
    }, b"NaN")
    with pytest.raises(ValueError):
        handler._read_form()


def test_signature_decoder_rejects_non_alphabet_characters():
    assert _handler({"X-HUITZILOPOCHTLI-Sig": "A!!A"})._sig_header() == b""
    assert _handler({"X-HUITZILOPOCHTLI-Sig": "QUJD"})._sig_header() == b"ABC"
