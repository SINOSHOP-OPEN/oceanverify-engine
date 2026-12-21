# -*- coding: utf-8 -*-
"""A small reader for the subset of JSON Schema that the bundle uses.

The bundle manifest has a schema, and the schema has to mean something. A
verifier that installs nothing cannot use a library for it, so the part of
the schema language that the manifest uses is read here: objects, arrays,
strings, integers and booleans, with the keywords required, properties,
additionalProperties, const, enum, pattern, minLength, minimum, maxLength,
minItems, minProperties and items.

A schema that uses a keyword this reader does not know is reported as
unsupported, so that a schema is never half applied.
"""
from __future__ import annotations

import re

SUPPORTED_KEYWORDS = (
    "$schema", "$id", "title", "description", "type", "const", "enum",
    "required", "properties", "additionalProperties", "pattern", "minLength",
    "maxLength", "minimum", "maximum", "minItems", "maxItems", "minProperties",
    "maxProperties", "items",
)

_TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "boolean": bool,
    "null": type(None),
}


class SchemaError(Exception):
    """The schema cannot be read, or uses something this reader does not know."""


def _type_matches(value, name: str) -> bool:
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    expected = _TYPES.get(name)
    if expected is None:
        raise SchemaError("SCHEMA_TYPE_UNSUPPORTED:" + name)
    if expected is dict or expected is list or expected is str:
        return isinstance(value, expected)
    return isinstance(value, expected)


def _unsupported_keywords(schema, path):
    if not isinstance(schema, dict):
        raise SchemaError("SCHEMA_NOT_AN_OBJECT:" + path)
    for key in schema:
        if key not in SUPPORTED_KEYWORDS:
            raise SchemaError("SCHEMA_KEYWORD_UNSUPPORTED:%s:%s" % (path, key))


def validate(instance, schema, path: str = "$"):
    """Check an instance against a schema; return the list of failures."""
    _unsupported_keywords(schema, path)
    failures = []

    if "type" in schema:
        names = schema["type"]
        if isinstance(names, str):
            names = [names]
        if not any(_type_matches(instance, name) for name in names):
            failures.append("%s:TYPE_EXPECTED_%s" % (path, "|".join(names)))
            return failures

    if "const" in schema and instance != schema["const"]:
        failures.append("%s:CONST_EXPECTED_%r" % (path, schema["const"]))
    if "enum" in schema and instance not in schema["enum"]:
        failures.append("%s:NOT_IN_ENUM" % path)

    if isinstance(instance, str):
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            failures.append("%s:PATTERN_NOT_MATCHED" % path)
        if "minLength" in schema and len(instance) < schema["minLength"]:
            failures.append("%s:TOO_SHORT" % path)
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            failures.append("%s:TOO_LONG" % path)

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            failures.append("%s:BELOW_MINIMUM" % path)
        if "maximum" in schema and instance > schema["maximum"]:
            failures.append("%s:ABOVE_MAXIMUM" % path)

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            failures.append("%s:TOO_FEW_ITEMS" % path)
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            failures.append("%s:TOO_MANY_ITEMS" % path)
        if "items" in schema:
            for index, item in enumerate(instance):
                failures.extend(validate(item, schema["items"], "%s[%d]" % (path, index)))

    if isinstance(instance, dict):
        if "minProperties" in schema and len(instance) < schema["minProperties"]:
            failures.append("%s:TOO_FEW_PROPERTIES" % path)
        if "maxProperties" in schema and len(instance) > schema["maxProperties"]:
            failures.append("%s:TOO_MANY_PROPERTIES" % path)
        for name in schema.get("required", []):
            if name not in instance:
                failures.append("%s:REQUIRED_PROPERTY_MISSING:%s" % (path, name))
        properties = schema.get("properties") or {}
        for name, value in instance.items():
            if name in properties:
                failures.extend(validate(value, properties[name], "%s.%s" % (path, name)))
            elif schema.get("additionalProperties") is False:
                failures.append("%s:PROPERTY_NOT_ALLOWED:%s" % (path, name))
            elif isinstance(schema.get("additionalProperties"), dict):
                failures.extend(validate(value, schema["additionalProperties"],
                                          "%s.%s" % (path, name)))
    return failures
