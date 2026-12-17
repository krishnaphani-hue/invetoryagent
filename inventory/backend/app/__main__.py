"""Start the server with the settings from .env:  python -m app   (run from the backend folder)

Same command on Windows, Linux, in Docker or under a service manager. HOST and APP_PORT decide where it
listens. When nginx runs on the same machine in front of it, uvicorn trusts nginx's X-Forwarded-* headers
(proxy headers are on by default and trusted from 127.0.0.1; set FORWARDED_ALLOW_IPS if the proxy is elsewhere).
"""
import socket

import uvicorn

from app.config import settings

def _bind(hosts: list[str], port: int) -> list[socket.socket]:
    """One listening socket per address (HOST may list several, e.g. 127.0.0.1,192.168.117.1)."""
    socks = []
    for h in hosts:
        sock = socket.socket(socket.AF_INET6 if ":" in h else socket.AF_INET, socket.SOCK_STREAM)
        sock.bind((h, port))
        sock.listen(2048)
        sock.set_inheritable(True)
        socks.append(sock)
    return socks


if __name__ == "__main__":
    hosts = [h.strip() for h in settings.host.split(",") if h.strip()]
    print(f"Asset Inventory Server on {', '.join(f'http://{h}:{settings.app_port}' for h in hosts)}  (Ctrl+C to stop)")
    if all(h in ("127.0.0.1", "localhost") for h in hosts):
        print("Local mode: only this computer can connect. Set HOST=0.0.0.0 in .env to accept other machines.")
    if not settings.ingest_api_key:
        print("INGEST_API_KEY is empty: agents can POST without a key.")
    if len(hosts) == 1:
        uvicorn.run("app.main:app", host=hosts[0], port=settings.app_port)
    else:  # several addresses: bind them ourselves and hand the sockets to uvicorn
        uvicorn.Server(uvicorn.Config("app.main:app")).run(sockets=_bind(hosts, settings.app_port))
