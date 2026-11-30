"""v5.4: new payload files exist/load, and the deserialization-blob detector."""

import os
import bounty_recon as b

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NEW_PAYLOADS = ["xxe", "crlf", "open_redirect", "deserialization",
                "prototype_pollution", "graphql", "ldap_xpath"]


def test_new_payload_files_present_and_nonempty():
    for name in NEW_PAYLOADS:
        p = os.path.join(REPO, "Payloads", f"{name}.txt")
        assert os.path.isfile(p), f"missing Payloads/{name}.txt"
        assert os.path.getsize(p) > 100, f"Payloads/{name}.txt looks empty"


def test_chains_json_file_present():
    assert os.path.isfile(os.path.join(REPO, "exploit_chains", "chains.json"))


# ── deserialization blob detection ─────────────────────────────────────────────
def test_detect_java_php_dotnet_node_python():
    assert b.detect_serialized_blob("rO0ABXNyABdqYXZh")[0].startswith("Java")
    assert b.detect_serialized_blob('O:8:"stdClass":0:{}')[0].startswith("PHP")
    assert b.detect_serialized_blob("AAEAAAD/////AQAAAAAAAAAM")[0].startswith(".NET")
    assert b.detect_serialized_blob("gASVabcdefghij")[0].startswith("Python")
    assert "Node" in b.detect_serialized_blob("x_$$ND_FUNC$$_function(){}")[0]


def test_detect_ignores_benign_values():
    assert b.detect_serialized_blob("hello world") is None
    assert b.detect_serialized_blob("12345") is None
    assert b.detect_serialized_blob("") is None


def test_detect_urldecodes():
    # PHP blob url-encoded
    assert b.detect_serialized_blob("O%3A8%3A%22stdClass%22%3A0%3A%7B%7D") is not None
