"""Generation of .rdp and WireGuard .conf files for employees."""

from __future__ import annotations

from pathlib import Path


def generate_rdp_file(employee_dir: Path, username: str, server_ip: str) -> Path:
    """Generate UTF-16 LE .rdp file optimized for 50 Mbps channel."""
    employee_dir.mkdir(parents=True, exist_ok=True)
    rdp_path = employee_dir / f"{username}.rdp"

    lines = [
        f"full address:s:{server_ip}",
        f"username:s:{username}",
        "prompt for credentials:i:1",
        "screen mode id:i:2",
        "use multimon:i:0",
        "session bpp:i:32",
        "compression:i:1",
        "connection type:i:6",
        "networkautodetect:i:1",
        "bandwidthautodetect:i:1",
        "bitmapcachepersistenable:i:1",
        "disable wallpaper:i:1",
        "disable full window drag:i:1",
        "disable menu anims:i:1",
        "redirectclipboard:i:1",
        "audiomode:i:0",
    ]
    content = "\r\n".join(lines) + "\r\n"
    # UTF-16 with BOM (UTF-16 LE on Windows) — standard Windows Unicode .rdp format
    rdp_path.write_bytes(content.encode("utf-16"))
    return rdp_path


def generate_wg_conf_file(
    employee_dir: Path,
    filename_stem: str,
    client_private_key: str,
    client_ip: str,
    server_public_key: str,
    endpoint: str,
    server_ip: str,
) -> Path:
    """Generate a WireGuard client .conf file restricted strictly to server_ip/32."""
    employee_dir.mkdir(parents=True, exist_ok=True)
    conf_path = employee_dir / f"{filename_stem}.conf"

    content = (
        "[Interface]\n"
        f"PrivateKey = {client_private_key}\n"
        f"Address = {client_ip}/32\n"
        "\n"
        "[Peer]\n"
        f"PublicKey = {server_public_key}\n"
        f"Endpoint = {endpoint}\n"
        f"AllowedIPs = {server_ip}/32\n"
        "PersistentKeepalive = 25\n"
    )
    conf_path.write_text(content, encoding="utf-8", newline="\n")
    return conf_path
