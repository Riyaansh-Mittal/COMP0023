import copy
import networkx as nx

class ValidationError:
    def __init__(self, message, path):
        self.message = message
        self.path = list(path)
        self.absolute_path = list(path)

class ConfigValidator:
    def __init__(self, schema):
        self._schema = schema

    def iter_errors(self, instance):
        yield from self._validate(self._schema, instance, [])

    def is_valid(self, instance):
        return next(self.iter_errors(instance), None) is None

    def _validate(self, schema, instance, path):
        if "type" in schema and not self._matches_type(instance, schema["type"]):
            yield ValidationError(
                "{!r} is not of type {!r}".format(instance, schema["type"]), path)
            return  # further keywords all assume the right type, so stop here

        if "const" in schema and instance != schema["const"]:
            yield ValidationError("{!r} was expected".format(schema["const"]), path)

        if "enum" in schema and instance not in schema["enum"]:
            yield ValidationError("{!r} is not one of {!r}".format(instance, schema["enum"]), path)

        if isinstance(instance, dict):
            yield from self._validate_object(schema, instance, path)
        elif isinstance(instance, list):
            yield from self._validate_array(schema, instance, path)

    def _validate_object(self, schema, instance, path):
        for key in schema.get("required", []):
            if key not in instance:
                yield ValidationError("{!r} is a required property".format(key), path)

        properties = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)
        for key, value in instance.items():
            if key in properties:
                yield from self._validate(properties[key], value, path + [key])
            elif additional is False:
                yield ValidationError(
                    "Additional properties are not allowed ({!r} was unexpected)".format(key), path)
            elif isinstance(additional, dict):
                yield from self._validate(additional, value, path + [key])

    def _validate_array(self, schema, instance, path):
        min_items = schema.get("minItems")
        if min_items is not None and len(instance) < min_items:
            yield ValidationError(
                "{!r} is too short - must have at least {} item(s)".format(instance, min_items), path)

        max_items = schema.get("maxItems")
        if max_items is not None and len(instance) > max_items:
            yield ValidationError(
                "{!r} is too long - must have at most {} item(s)".format(instance, max_items), path)

        items_schema = schema.get("items")
        if items_schema is not None:
            for i, item in enumerate(instance):
                yield from self._validate(items_schema, item, path + [i])

    @staticmethod
    def _matches_type(instance, type_name):
        if type_name == "object":
            return isinstance(instance, dict)
        if type_name == "array":
            return isinstance(instance, list)
        if type_name == "string":
            return isinstance(instance, str)
        if type_name == "integer":
            return isinstance(instance, int) and not isinstance(instance, bool)
        if type_name == "number":
            return isinstance(instance, (int, float)) and not isinstance(instance, bool)
        if type_name == "boolean":
            return isinstance(instance, bool)
        if type_name == "null":
            return instance is None
        return True

_STRING = {"type": "string"}
_STRING_PAIR = {"type": "array", "items": _STRING, "minItems": 2, "maxItems": 2}
_STRING_MAP = {"type": "object", "additionalProperties": _STRING}
_RELATION = {"enum": ["customer", "provider", "peer"]}

_LINK_PROPERTIES = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "revenues": _STRING,
    },
}

ROUTER_PARAMETERS_SCHEMAS_BY_PROTOCOL = {
    "ext": {
        "type": "object",
        "additionalProperties": False,
        "required": ["AS-ID", "relation"],
        "properties": {
            "AS-ID": _STRING,
            "relation": _RELATION,
        },
    },
    "EGP": {
        "type": "object",
        "required": ["AS-ID"],
        "properties": {
            "AS-ID": _STRING,
            "neighbours": _STRING_MAP,
            "relations": {"type": "object", "additionalProperties": _RELATION},
        },
    },
}

def _build_event_schema(required_extra, properties_extra):
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["type", "time"] + required_extra,
        "properties": {
            "type": _STRING,
            "time": {"type": "integer"},
            **properties_extra,
        },
    }

_ROUTE_EVENT_PROPERTIES = {"router": _STRING, "prefix": _STRING, "AS-path": _STRING}
_LINK_STATE_EVENT = _build_event_schema(["link"], {"link": _STRING_PAIR})
_DUMP_EVENT = _build_event_schema(["args"], {"args": _STRING})

EVENT_SCHEMAS_BY_TYPE = {
    "send": _build_event_schema(["src", "dest"], {"src": _STRING, "dest": _STRING, "ttl": {"type": "integer"}}),
    "uplink": _LINK_STATE_EVENT,
    "downlink": _LINK_STATE_EVENT,
    "newlinkproperties": _build_event_schema(["link", "properties"], {"link": _STRING, "properties": _LINK_PROPERTIES}),
    "stop": _build_event_schema([], {}),
    "dumpfib": _DUMP_EVENT,
    "dumpstats": _DUMP_EVENT,
    "showasgraph": _build_event_schema(["router"], {"router": _STRING}),
    "addroute": _build_event_schema(["router", "prefix", "AS-path"], {
        **_ROUTE_EVENT_PROPERTIES,
        "advert": {"type": "boolean", "default": True},
        "preferred": {"enum": ["always", "now"],
                      "notes": "default is 'always' for AS paths including only the AS of the EXT router (even if 'now' is specified), and 'now' otherwise"},
    }),
    "unsaferoute": _build_event_schema(["router", "prefix", "AS-path"], {**_ROUTE_EVENT_PROPERTIES, "used": {"type": "boolean", "default": True}}),
}

CONFIG_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["routers", "links", "routingProtocols", "events"],
    "properties": {
        "routers": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["rId", "ipAddress", "routingProtocol"],
                "properties": {
                    "rId": _STRING,
                    "ipAddress": _STRING,
                    "routingProtocol": {"enum": list(ROUTER_PARAMETERS_SCHEMAS_BY_PROTOCOL)},
                    "updateInterval": {"type": "integer"},
                },
            },
        },
        "links": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["id", "interfaces", "status", "properties"],
                "properties": {
                    "id": _STRING,
                    "interfaces": _STRING_PAIR,
                    "status": {"enum": ["up", "down"]},
                    "properties": _LINK_PROPERTIES,
                },
            },
        },
        "routingProtocols": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "ext": {"type": "object", "additionalProperties": {"type": "object"}},
                "EGP": {"type": "object", "additionalProperties": {"type": "object"}},
            },
        },
        "events": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["type"],
                "properties": {"type": _STRING},
            },
        },
        "notes": {},
    },
}

def get_config_violations(config):
    violations = _get_schema_violations(config)
    if len(violations) > 0:
        return violations
    return (_get_router_parameters_violations(config)
            + _get_revenues_violations(config)
            + _get_topology_violations(config)
            + _get_event_references_violations(config))

def apply_defaults(config):
    config = copy.deepcopy(config)
    for event in config["events"]:
        for (name, schema) in EVENT_SCHEMAS_BY_TYPE[event["type"]]["properties"].items():
            if "default" in schema and name not in event:
                event[name] = schema["default"]
    return config

def _describe_errors(schema, instance, base_path):
    violations = []
    for error in ConfigValidator(schema).iter_errors(instance):
        path = ".".join(str(p) for p in base_path + error.absolute_path)
        violations.append("{}: {}".format(path, error.message))
    return violations

def _get_schema_violations(config):
    violations = _describe_errors(CONFIG_SCHEMA, config, ["config"])
    if len(violations) > 0:
        return violations
    for i, event in enumerate(config["events"]):
        if event["type"] not in EVENT_SCHEMAS_BY_TYPE:
            violations.append("config.events.{}: unknown event type {!r}".format(i, event["type"]))
        else:
            violations += _describe_errors(EVENT_SCHEMAS_BY_TYPE[event["type"]], event, ["config", "events", i])
    return violations

def _get_router_parameters_violations(config):
    violations = []
    for router in config["routers"]:
        (router_id, protocol) = (router["rId"], router["routingProtocol"])
        protocol_parameters = config["routingProtocols"].get(protocol, {})
        if router_id not in protocol_parameters:
            violations.append("router {} has no entry in routingProtocols.{}".format(router_id, protocol))
        else:
            violations += _describe_errors(ROUTER_PARAMETERS_SCHEMAS_BY_PROTOCOL[protocol], protocol_parameters[router_id],
                                           ["config", "routingProtocols", protocol, router_id])
    return violations

def _get_revenues_violations(config):
    violations = []
    properties = [("link {}".format(l["id"]), l["properties"]) for l in config["links"]]
    properties += [("event {!r} at time {}".format(e["type"], e["time"]), e["properties"])
                   for e in config["events"] if e["type"] == "newlinkproperties"]
    for (description, props) in properties:
        if "revenues" not in props:
            continue
        try:
            int(props["revenues"])
        except ValueError:
            violations.append("{}: revenues {!r} must be a single integer".format(description, props["revenues"]))
    return violations

def _get_topology_violations(config):
    protocols = {r["rId"]: r["routingProtocol"] for r in config["routers"]}
    num_links = {r: 0 for r in protocols}
    graph = nx.Graph()
    graph.add_nodes_from(protocols)
    violations = []
    for link in config["links"]:
        routers = [iface.split("-")[0] for iface in link["interfaces"]]
        malformed = [iface for iface in link["interfaces"] if len(iface.split("-")) != 2]
        unknown = [r for r in routers if r not in protocols]
        if len(malformed) > 0:
            violations.append("link {}: interfaces {} are not in the format <router>-<interface>".format(link["id"], malformed))
        if len(unknown) > 0:
            violations.append("link {}: unknown routers {}".format(link["id"], unknown))
        if len(malformed) + len(unknown) > 0:
            continue
        graph.add_edge(routers[0], routers[1])
        for r in routers:
            num_links[r] += 1
        if protocols[routers[0]] != "EGP" and protocols[routers[1]] != "EGP":
            violations.append("link {}: connects two EXT routers ({} and {})".format(link["id"], routers[0], routers[1]))
    for r in protocols:
        if protocols[r] == "ext" and num_links[r] != 1:
            violations.append("EXT router {} must have exactly one link, but has {}".format(r, num_links[r]))
    if not nx.is_connected(graph):
        components = [sorted(c) for c in nx.connected_components(graph)]
        violations.append("topology is not connected: its parts are {}".format(components))
    return violations

def _get_event_references_violations(config):
    router_ids = {r["rId"] for r in config["routers"]}
    egp_ids = {r["rId"] for r in config["routers"] if r["routingProtocol"] == "EGP"}
    link_ids = {l["id"] for l in config["links"]}
    interfaces = [l["interfaces"] for l in config["links"]]
    violations = []
    for event in config["events"]:
        description = "event {!r} at time {}".format(event["type"], event["time"])
        if event["type"] == "send" and event["src"] not in router_ids:
            violations.append("{}: unknown router {}".format(description, event["src"]))
        elif event["type"] in ["addroute", "unsaferoute", "showasgraph"] and event["router"] not in router_ids:
            violations.append("{}: unknown router {}".format(description, event["router"]))
        elif event["type"] in ["addroute", "unsaferoute"] and event["router"] in egp_ids:
            violations.append("{}: router {} is an EGP router, but only EXT routers support this event".format(description, event["router"]))
        elif event["type"] in ["dumpfib", "dumpstats"] and event["args"] != "all" and event["args"] not in router_ids:
            violations.append("{}: unknown router {}".format(description, event["args"]))
        elif event["type"] in ["uplink", "downlink"] and event["link"] not in interfaces:
            violations.append("{}: no link has interfaces {}, in this order".format(description, event["link"]))
        elif event["type"] == "newlinkproperties" and event["link"] not in link_ids:
            violations.append("{}: unknown link {}".format(description, event["link"]))
    return violations
