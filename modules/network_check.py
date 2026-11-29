import ipaddress
import os
TAILSCALE_NETWORK = ipaddress.ip_network("100.64.0.0/10")
def check_tailscale(ip_address):
    
     # Mode pengujian lokal
    if os.getenv("ALLOW_LOCAL") == "1":
        if ip_address in ("127.0.0.1", "::1"):
            return True
    try:
        client_ip = ipaddress.ip_address(ip_address)
        return client_ip in TAILSCALE_NETWORK
    except ValueError:
        return False