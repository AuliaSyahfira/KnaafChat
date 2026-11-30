import ipaddress
import os

TAILSCALE_V4 = ipaddress.ip_network("100.64.0.0/10")
TAILSCALE_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")


def check_tailscale(ip_address):
    try:
        client_ip = ipaddress.ip_address((ip_address or "").strip())
    except ValueError:
        return False

    # Alamat IPv4 yang dibungkus IPv6 (::ffff:100.x.x.x) dianggap IPv4 biasa
    if isinstance(client_ip, ipaddress.IPv6Address) and client_ip.ipv4_mapped:
        client_ip = client_ip.ipv4_mapped

    # Mode pengujian lokal (jalankan server dengan ALLOW_LOCAL=1)
    if os.getenv("ALLOW_LOCAL") == "1" and client_ip.is_loopback:
        return True

    return client_ip in TAILSCALE_V4 or client_ip in TAILSCALE_V6
