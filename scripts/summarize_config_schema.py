#!/usr/bin/env python3
"""
Visualizes the simulator's own configuration-file schema (lib/config_schema.py) as a tree,
so its shape can be read at a glance instead of by re-deriving it from the schema dicts
themselves. Imports CONFIG_SCHEMA/ROUTER_PARAMETERS_SCHEMAS_BY_PROTOCOL/EVENT_SCHEMAS_BY_TYPE
directly (rather than re-describing them by hand), so this can never drift out of sync with what
ConfigValidator actually enforces.

Each object's properties are printed as children, annotated "[required]" or "[optional]". Whether
anything else is accepted is stated on the object's own line: most object schemas reject any other
property, but the EGP router parameters and the generic "events" entries allow them. An array's
element shape is shown as a single "[each item]" child. An object whose "additionalProperties" is
itself a schema (used by "neighbours"/"relations", which map an arbitrary interface name to a
value) is shown as a single "<any key>" child instead of a fixed property list. A property's
"default" is shown on its line, and its "notes" (if any) on the line below.

CONFIG_SCHEMA's own "routingProtocols.ext"/"routingProtocols.EGP"/"events" properties only hold
generic objects - their real shapes live in ROUTER_PARAMETERS_SCHEMAS_BY_PROTOCOL (by protocol) and
EVENT_SCHEMAS_BY_TYPE (by "type") instead, so this script defers to those two separate sections
rather than expanding a meaningless "object, any properties" node.

This is static analysis of the schema module only - it never reads or validates any actual
config file. It also only shows schemas: the checks that get_config_violations runs on top of them
(references, revenues, topology) are not displayed.

Usage:
    python3 summarize_config_schema.py [--no-color]
"""

import os
import sys

_DIRPATH = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(_DIRPATH), "lib"))


class Color:
    BOLD = "\033[1m"
    RESET = "\033[0m"

    def __init__(self, enabled):
        self.enabled = enabled

    def wrap(self, code, text):
        if not self.enabled:
            return text
        return "{}{}{}".format(code, text, self.RESET)

    def bold(self, text):
        return self.wrap(self.BOLD, text)

from config_schema import CONFIG_SCHEMA, ROUTER_PARAMETERS_SCHEMAS_BY_PROTOCOL, EVENT_SCHEMAS_BY_TYPE

# CONFIG_SCHEMA's own "ext"/"EGP"/"events" properties only hold generic objects - deferred to the
# separate sections below instead of being expanded inline.
_DEFERRED = {
    "ext": "maps each router's rId to its parameters, see \"ROUTER_PARAMETERS_SCHEMAS_BY_PROTOCOL\" below",
    "EGP": "maps each router's rId to its parameters, see \"ROUTER_PARAMETERS_SCHEMAS_BY_PROTOCOL\" below",
    "events": "see \"EVENT_SCHEMAS_BY_TYPE\" below, dispatched by each entry's own \"type\"",
}


def _describe_schema(schema):
    parts = []
    t = schema.get("type")
    if t:
        parts.append("type: {}".format(t))
    if "const" in schema:
        parts.append("const: {!r}".format(schema["const"]))
    if "enum" in schema:
        parts.append("enum: {!r}".format(schema["enum"]))
    if "minItems" in schema:
        parts.append("minItems: {}".format(schema["minItems"]))
    if "maxItems" in schema:
        parts.append("maxItems: {}".format(schema["maxItems"]))
    if "default" in schema:
        parts.append("default: {!r}".format(schema["default"]))
    if t == "object":
        additional = schema.get("additionalProperties", True)
        if additional is False:
            parts.append("no other properties allowed")
        elif additional is True:
            parts.append("any other property also allowed, unvalidated")
        # additional as a dict is shown via the "<any key>" child instead, see _children_of.
    return ", ".join(parts)


def _children_of(schema, defer):
    # Returns a list of (label, child_schema, deferred_note) triples - defer_note is None
    # unless this child's key is one of "defer"'s (see _DEFERRED above).
    children = []
    t = schema.get("type")
    if t == "object":
        required = set(schema.get("required", []))
        for key, child_schema in schema.get("properties", {}).items():
            marker = "required" if key in required else "optional"
            children.append(("{} [{}]".format(key, marker), child_schema, defer.get(key)))
        additional = schema.get("additionalProperties")
        if isinstance(additional, dict):
            children.append(("<any key>", additional, None))
    elif t == "array":
        items = schema.get("items")
        if items is not None:
            children.append(("[each item]", items, None))
    return children


def _print_schema_tree(label, schema, prefix, is_last, is_root, out, defer):
    desc = _describe_schema(schema)
    text = "{} - {}".format(label, desc) if desc else label
    line = text if is_root else prefix + ("└── " if is_last else "├── ") + text
    out.append(line)

    child_prefix = "" if is_root else prefix + ("    " if is_last else "│   ")
    children = _children_of(schema, defer)
    # notes are printed below the line of the schema, keeping the tree lines towards its children (if any)
    if "notes" in schema:
        out.append(child_prefix + ("│   " if children else "    ") + schema["notes"])
    for i, (child_label, child_schema, note) in enumerate(children):
        is_last_child = (i == len(children) - 1)
        if note:
            connector = "└── " if is_last_child else "├── "
            out.append("{}{}{} - {}".format(child_prefix, connector, child_label, note))
            continue
        _print_schema_tree(child_label, child_schema, child_prefix, is_last_child, False, out, defer)


def build_schema_lines(color=None):
    if color is None:
        color = Color(enabled=False)
    out = ["", color.bold("** CONFIG_SCHEMA **"), ""]
    _print_schema_tree("CONFIG_SCHEMA", CONFIG_SCHEMA, "", True, True, out, _DEFERRED)
    out.append("")

    out.append(color.bold("** ROUTER_PARAMETERS_SCHEMAS_BY_PROTOCOL **"))
    out.append("")
    for protocol in sorted(ROUTER_PARAMETERS_SCHEMAS_BY_PROTOCOL):
        _print_schema_tree(protocol, ROUTER_PARAMETERS_SCHEMAS_BY_PROTOCOL[protocol], "", True, True, out, {})
        out.append("")

    out.append(color.bold("** EVENT_SCHEMAS_BY_TYPE **"))
    out.append("")
    for event_type in sorted(EVENT_SCHEMAS_BY_TYPE):
        _print_schema_tree(event_type, EVENT_SCHEMAS_BY_TYPE[event_type], "", True, True, out, {})
        out.append("")

    return out


def main():
    no_color = "--no-color" in sys.argv[1:]
    color = Color(enabled=not no_color and sys.stdout.isatty())
    for line in build_schema_lines(color):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
