"""Compile named VMess endpoints into listeners, upstreams and routing rules."""
import json

from .protocols import PROTOCOLS


def fields(value, required, optional=()):
    if not isinstance(value, dict):
        raise ValueError("expected a configuration object")
    missing = set(required) - value.keys()
    unknown = value.keys() - set(required) - set(optional)
    if missing or unknown:
        raise ValueError(f"missing fields {sorted(missing)}, unknown fields {sorted(unknown)}")


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate field {key}")
        result[key] = value
    return result


def compile_endpoint(spec, directory):
    if not isinstance(spec, dict) or spec.get("role") not in ("client", "server"):
        raise ValueError("role must be client or server")
    client = spec["role"] == "client"
    common = ("name", "role", "protocol", "port", "uuid_file")
    fields(spec, common + (("server",) if client else ()),
           ("listen_port",) if client else ("bind",))
    for key in ("name", "uuid_file", "protocol", "server", "bind"):
        if key in spec and (not isinstance(spec[key], str) or not spec[key].strip()):
            raise ValueError(f"{key} must be a nonempty string")
    for key in ("port", "listen_port"):
        if key in spec and type(spec[key]) is not int:
            raise ValueError(f"{key} must be an integer")
    adapter = PROTOCOLS.get(spec["protocol"])
    if adapter is None:
        raise ValueError(f"unknown protocol {spec['protocol']}")
    user = (directory / spec["uuid_file"]).read_text(encoding="utf-8").strip()
    if client:
        return adapter.client_config(spec["server"], spec["port"],
                                     spec.get("listen_port", 1080), user)
    return adapter.server_config(spec.get("bind", "127.0.0.1"), spec["port"], user)


def load(path):
    data = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_keys)
    fields(data, ("version", "endpoints"))
    if type(data["version"]) is not int or data["version"] != 1:
        raise ValueError("expected configuration version 1")
    if not isinstance(data["endpoints"], list) or not data["endpoints"]:
        raise ValueError("at least one endpoint is required")
    config = {"inbounds": [], "outbounds": [], "routing": {"rules": []}}
    listeners = set()
    names = set()
    for index, spec in enumerate(data["endpoints"], 1):
        try:
            pair = compile_endpoint(spec, path.parent)
            name = spec["name"]
            inbound, = pair["inbounds"]
            outbound, = pair["outbounds"]
            listener = (inbound["listen"], inbound["port"])
            if name in names or listener in listeners:
                raise ValueError("duplicate endpoint name or listener")
            listeners.add(listener)
            names.add(name)
        except (ValueError, OSError) as error:
            raise ValueError(f"endpoint {index}: {error}") from error
        inbound["tag"] = f"in-{name}"
        outbound["tag"] = f"out-{name}"
        config["inbounds"].append(inbound)
        config["outbounds"].append(outbound)
        config["routing"]["rules"].append({"type": "field", "inboundTag": [inbound["tag"]],
                                           "outboundTag": outbound["tag"]})
    return config
