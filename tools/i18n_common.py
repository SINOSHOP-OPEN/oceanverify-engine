# -*- coding: utf-8 -*-
"""Shared helpers for the bilingual publication gates.

Standard library only. Parses the restricted YAML subset used by
docs/i18n/content.yaml and provides deterministic digest helpers. This module
is duplicated byte-for-byte in both applying repositories.
"""
import hashlib
import json
import os

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
I18N_DIR = "docs/i18n"
CONTENT_REL = I18N_DIR + "/content.yaml"
TERMS_REL = I18N_DIR + "/terminology.json"
FACTS_REL = I18N_DIR + "/protected-facts.json"


def _scalar(raw):
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        out = []
        i = 1
        mapping = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}
        while i < len(value) - 1:
            ch = value[i]
            if ch == "\\" and i + 1 < len(value) - 1:
                nxt = value[i + 1]
                out.append(mapping.get(nxt, nxt))
                i += 2
            else:
                out.append(ch)
                i += 1
        return "".join(out)
    if len(value) >= 2 and value[0] == value[-1] == "'":
        return value[1:-1].replace("''", "'")
    return value


def parse_yaml(text):
    """Parse the restricted YAML subset: nested maps, dash lists, scalar strings.

    Double-quoted strings support backslash escapes. Plain scalars are returned
    as strings. This is intentionally small and deterministic: no anchors, no
    tags, no implicit numeric coercion.
    """
    rows = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        rows.append((indent, line.strip(), number))
    if not rows:
        return {}

    def parse(index, indent):
        is_list = rows[index][1].startswith("-")
        node = [] if is_list else {}
        while index < len(rows):
            ind, content, line_no = rows[index]
            if ind < indent:
                break
            if ind > indent:
                raise ValueError("unexpected indentation at line %d" % line_no)
            if is_list:
                if not content.startswith("-"):
                    break
                rest = content[1:].strip()
                index += 1
                if not rest:
                    if index < len(rows) and rows[index][0] > indent:
                        value, index = parse(index, rows[index][0])
                    else:
                        value = {}
                    node.append(value)
                elif ":" in rest:
                    item = {}
                    key, value = rest.split(":", 1)
                    key = key.strip()
                    value = value.strip()
                    if not value and index < len(rows) and rows[index][0] > indent:
                        item[key], index = parse(index, rows[index][0])
                    else:
                        item[key] = _scalar(value)
                    while index < len(rows) and rows[index][0] > indent:
                        child_indent, child_text, child_line = rows[index]
                        if child_text.startswith("-"):
                            break
                        if ":" not in child_text:
                            raise ValueError("bad list continuation at line %d" % child_line)
                        ckey, cvalue = child_text.split(":", 1)
                        ckey = ckey.strip()
                        cvalue = cvalue.strip()
                        index += 1
                        if not cvalue and index < len(rows) and rows[index][0] > child_indent:
                            item[ckey], index = parse(index, rows[index][0])
                        else:
                            item[ckey] = _scalar(cvalue)
                    node.append(item)
                else:
                    node.append(_scalar(rest))
            else:
                if content.startswith("-"):
                    break
                if ":" not in content:
                    raise ValueError("bad mapping at line %d" % line_no)
                key, value = content.split(":", 1)
                key = key.strip()
                value = value.strip()
                index += 1
                if not value and index < len(rows) and rows[index][0] > indent:
                    node[key], index = parse(index, rows[index][0])
                elif not value:
                    node[key] = {}
                else:
                    node[key] = _scalar(value)
        return node, index

    parsed, _ = parse(0, rows[0][0])
    return parsed


def read(rel):
    path = os.path.join(BASE, rel.replace("/", os.sep))
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def load_json(rel):
    text = read(rel)
    if text is None:
        return None
    return json.loads(text)


def file_digest(rel):
    path = os.path.join(BASE, rel.replace("/", os.sep))
    if not os.path.isfile(path):
        return None
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def digest_obj(obj, excluded=()):
    body = {k: v for k, v in obj.items() if k not in excluded}
    canon = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()
