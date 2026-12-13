"""VMess TCP adapter for the V2Ray v5 JSON backend."""
from uuid import UUID


def endpoint(address, port):
    if not address.strip():
        raise ValueError("address is required")
    if not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")


def outbound(address, port, user_id):
    endpoint(address, port)
    user = {"id": str(UUID(user_id)), "alterId": 0, "security": "auto"}
    server = {"address": address, "port": port, "users": [user]}
    return {"protocol": "vmess", "settings": {"vnext": [server]}}


def inbound(address, port, user_id):
    endpoint(address, port)
    return {"listen": address, "port": port, "protocol": "vmess",
            "settings": {"clients": [{"id": str(UUID(user_id)), "alterId": 0}]}}


def client_config(address, port, local_port, user_id):
    endpoint("127.0.0.1", local_port)
    socks = {"listen": "127.0.0.1", "port": local_port,
             "protocol": "socks", "settings": {"udp": False}}
    return {"inbounds": [socks], "outbounds": [outbound(address, port, user_id)]}


def server_config(address, port, user_id):
    return {"inbounds": [inbound(address, port, user_id)],
            "outbounds": [{"protocol": "freedom", "settings": {}}]}
