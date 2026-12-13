"""VMess outbound configuration for the V2Ray v5 JSON backend."""
from uuid import UUID


def outbound(address, port, user_id):
    if not address.strip():
        raise ValueError("server address is required")
    if not 1 <= port <= 65535:
        raise ValueError("server port must be between 1 and 65535")
    user = {"id": str(UUID(user_id)), "alterId": 0, "security": "auto"}
    server = {"address": address, "port": port, "users": [user]}
    return {"protocol": "vmess", "settings": {"vnext": [server]}}
