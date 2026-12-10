"""Optional JSON config for CarveHawk.

A config file lets the user add their own signatures without editing
the code. The tool works fully without a config file; built-in
signatures are always loaded first and a custom signature with the
same name replaces the built-in one.
"""

import json

from .signatures import Signature


def _parse_hex(value: str, field_name: str) -> bytes:
    """Parse a hex string such as 'FF D8 FF' or 'ffd8ff' into bytes."""
    cleaned = value.replace(" ", "").replace("0x", "")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(
            "config signature field '%s' is not valid hex: %s"
            % (field_name, value)) from exc


def load_config(path: str) -> list[Signature]:
    """Load custom signatures from a JSON config file.

    Expected format:
        {
          "signatures": [
            {
              "name": "MYFORMAT",
              "extension": "myf",
              "header_hex": "4D 59 46",
              "footer_hex": "45 4E 44",
              "max_size": 10485760,
              "description": "My custom format"
            }
          ]
        }

    Only footer-based signatures can be added through config.
    """
    with open(path, "r", encoding="utf-8") as handle:
        raw = json.load(handle)
    if not isinstance(raw, dict) or "signatures" not in raw:
        raise ValueError(
            "config file must be a JSON object with a 'signatures' list")
    signatures: list[Signature] = []
    for entry in raw["signatures"]:
        if not isinstance(entry, dict):
            raise ValueError("each config signature must be an object")
        for required in ("name", "extension", "header_hex"):
            if required not in entry:
                raise ValueError(
                    "config signature is missing '%s'" % required)
        footer_hex = entry.get("footer_hex")
        signatures.append(Signature(
            name=str(entry["name"]).upper(),
            extension=str(entry["extension"]).lstrip("."),
            header=_parse_hex(str(entry["header_hex"]), "header_hex"),
            footer=_parse_hex(str(footer_hex), "footer_hex")
            if footer_hex else None,
            max_size=int(entry.get("max_size", 50 * 1024 * 1024)),
            description=str(entry.get("description", "Custom signature")),
            end_mode="footer",
            notes="Loaded from user config file.",
        ))
    return signatures


def merge_signatures(builtin: list[Signature],
                     custom: list[Signature]) -> list[Signature]:
    """Merge custom signatures over built-ins (same name replaces)."""
    merged = {sig.name.upper(): sig for sig in builtin}
    for sig in custom:
        merged[sig.name.upper()] = sig
    return list(merged.values())


def example_config() -> dict:
    """Return an example config dict (also shipped as examples/)."""
    return {
        "signatures": [
            {
                "name": "MYFORMAT",
                "extension": "myf",
                "header_hex": "4D 59 46 00",
                "footer_hex": "45 4E 44 00",
                "max_size": 10485760,
                "description": "Example custom format (header MYF, footer END)",
            }
        ]
    }
