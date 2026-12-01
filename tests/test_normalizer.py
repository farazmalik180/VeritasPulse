"""Tests for input normalization, URL extraction, and 1,500-char trimming."""

from veritaspulse.normalizer import ImageAttachment, normalize_input


def test_normalizer_extracts_fields_and_dedups_urls() -> None:
    payload = {
        "body": {
            "sender_id": "tg-9988",
            "message": "Check https://example.xyz/claim, and also https://example.xyz/claim and https://bit.ly/abc!",
            "url": "https://explicit.org/info",
            "image_url": "https://cdn.example.com/screenshot.png",
        }
    }
    res = normalize_input(payload)
    assert res.sender_id == "tg-9988"
    assert res.urls == [
        "https://explicit.org/info",
        "https://example.xyz/claim",
        "https://bit.ly/abc",
    ]
    assert res.has_image is True
    assert res.image_attachment is not None
    assert res.image_attachment.url == "https://cdn.example.com/screenshot.png"
    assert res.was_truncated is False


def test_normalizer_trims_to_1500_chars() -> None:
    long_msg = "A" * 2100
    res = normalize_input({"senderId": "u1", "text": long_msg}, max_chars=1500)
    assert len(res.normalized_text) == 1500
    assert res.original_length == 2100
    assert res.was_truncated is True


def test_normalizer_defaults_sender_and_preserves_binary_attachment() -> None:
    att = ImageAttachment(filename="proof.png", content_type="image/png", size_bytes=2048)
    res = normalize_input({"query": "Is this real?"}, attachment=att)
    assert res.sender_id == "anonymous"
    assert res.has_image is True
    assert res.image_attachment is not None
    assert res.image_attachment.filename == "proof.png"
