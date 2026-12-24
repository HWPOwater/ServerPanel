"""Keenetic RCI API client for WireGuard peer management."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

import requests


class KeeneticError(Exception):
    """Base exception for Keenetic API errors."""


class KeeneticAuthError(KeeneticError):
    """Raised when authentication with Keenetic router fails."""


@dataclass
class WireGuardInterfaceInfo:
    interface_id: str
    description: str
    public_key: str


class KeeneticAPI:
    """Client for Keenetic router RCI HTTP API."""

    def __init__(self, ip: str, login: str, password: str, timeout: float = 8.0) -> None:
        self.ip = ip.strip().removeprefix("http://").removeprefix("https://").rstrip("/")
        self.login = login.strip()
        self.password = password
        self.timeout = timeout
        self.base_url = f"http://{self.ip}"
        self.session = requests.Session()
        self._authenticated = False

    def _request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        url = f"{self.base_url}{path}"
        kwargs.setdefault("timeout", self.timeout)
        try:
            return self.session.request(method, url, **kwargs)
        except requests.exceptions.ConnectTimeout as exc:
            raise KeeneticError(
                f"Роутер Keenetic ({self.ip}) не отвечает (превышен таймаут подключения)."
            ) from exc
        except requests.exceptions.ConnectionError as exc:
            raise KeeneticError(
                f"Не удалось подключиться к роутеру Keenetic по адресу {self.ip}. "
                "Проверьте IP-адрес и доступность сети."
            ) from exc
        except requests.exceptions.RequestException as exc:
            raise KeeneticError(f"Ошибка сети при обращении к Keenetic: {exc}") from exc

    def authenticate(self) -> None:
        """Perform Keenetic MD5+SHA256 challenge-response authentication via /auth."""
        if not self.ip:
            raise KeeneticAuthError("Не указан IP-адрес роутера Keenetic в настройках.")
        if not self.login:
            raise KeeneticAuthError("Не указан логин роутера Keenetic в настройках.")

        resp = self._request("GET", "/auth")
        if resp.status_code == 200:
            self._authenticated = True
            return

        if resp.status_code != 401:
            raise KeeneticAuthError(
                f"Неожиданный ответ роутера при авторизации (HTTP {resp.status_code})."
            )

        realm = resp.headers.get("X-NDM-Realm")
        challenge = resp.headers.get("X-NDM-Challenge")
        if not realm or not challenge:
            raise KeeneticAuthError(
                "Роутер не вернул заголовки X-NDM-Realm / X-NDM-Challenge. "
                "Убедитесь, что указан корректный адрес роутера Keenetic."
            )

        md5_hex = hashlib.md5(
            f"{self.login}:{realm}:{self.password}".encode("utf-8")
        ).hexdigest()
        sha256_hex = hashlib.sha256(
            f"{challenge}{md5_hex}".encode("utf-8")
        ).hexdigest()

        auth_resp = self._request(
            "POST",
            "/auth",
            json={"login": self.login, "password": sha256_hex},
        )
        if auth_resp.status_code == 200:
            self._authenticated = True
            return
        if auth_resp.status_code == 401:
            raise KeeneticAuthError("Неверный логин или пароль от роутера Keenetic.")
        raise KeeneticAuthError(
            f"Ошибка авторизации на роутере Keenetic (HTTP {auth_resp.status_code})."
        )

    def _ensure_auth(self) -> None:
        if not self._authenticated:
            self.authenticate()

    def _rci_get(self, path: str) -> Any:
        self._ensure_auth()
        resp = self._request("GET", path)
        if resp.status_code == 401:
            self._authenticated = False
            self.authenticate()
            resp = self._request("GET", path)
        if resp.status_code == 404:
            return None
        if resp.status_code >= 400:
            raise KeeneticError(f"Ошибка RCI GET {path} (HTTP {resp.status_code}).")
        try:
            return resp.json()
        except ValueError:
            return None

    def _rci_post(self, path: str, payload: dict[str, Any]) -> Any:
        self._ensure_auth()
        resp = self._request("POST", path, json=payload)
        if resp.status_code == 401:
            self._authenticated = False
            self.authenticate()
            resp = self._request("POST", path, json=payload)
        if resp.status_code >= 400:
            raise KeeneticError(
                f"Ошибка RCI POST {path} (HTTP {resp.status_code}): {resp.text[:200]}"
            )
        try:
            return resp.json()
        except ValueError:
            return {}

    @staticmethod
    def _has_rci_error(data: Any) -> str | None:
        """Inspect Keenetic RCI JSON response for embedded error statuses."""
        if isinstance(data, dict):
            status_list = data.get("status")
            if isinstance(status_list, list):
                for item in status_list:
                    if isinstance(item, dict) and item.get("status") == "error":
                        return str(item.get("message") or item.get("code") or "Ошибка RCI")
            for value in data.values():
                if isinstance(value, (dict, list)):
                    err = KeeneticAPI._has_rci_error(value)
                    if err:
                        return err
        elif isinstance(data, list):
            for item in data:
                err = KeeneticAPI._has_rci_error(item)
                if err:
                    return err
        return None

    @staticmethod
    def _extract_public_key(iface_data: dict[str, Any]) -> str:
        """Extract WireGuard public key from various KeeneticOS JSON layouts."""
        if not isinstance(iface_data, dict):
            return ""
        for key in ("public-key", "public_key"):
            val = iface_data.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        wg_block = iface_data.get("wireguard")
        if isinstance(wg_block, dict):
            for key in ("public-key", "public_key"):
                val = wg_block.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()
        return ""

    def find_wg_interface(self, interface_name: str = "keenetic_server") -> WireGuardInterfaceInfo:
        """Find WireGuard interface by description (or fallback to first Wireguard interface)."""
        data = self._rci_get("/rci/show/interface")
        if not data:
            raise KeeneticError("Не удалось получить список интерфейсов с роутера Keenetic.")

        items: list[tuple[str, dict[str, Any]]] = []
        if isinstance(data, dict):
            for iface_id, iface_obj in data.items():
                if isinstance(iface_obj, dict):
                    items.append((str(iface_obj.get("id") or iface_id), iface_obj))
        elif isinstance(data, list):
            for iface_obj in data:
                if isinstance(iface_obj, dict):
                    items.append((str(iface_obj.get("id") or ""), iface_obj))

        target_lower = interface_name.strip().lower()
        exact_match: tuple[str, dict[str, Any]] | None = None
        fallback_wg: tuple[str, dict[str, Any]] | None = None

        for iface_id, iface_obj in items:
            desc = str(iface_obj.get("description") or "").strip()
            iface_type = str(iface_obj.get("type") or "").strip().lower()
            if desc.lower() == target_lower or iface_id.lower() == target_lower:
                exact_match = (iface_id, iface_obj)
                break
            if iface_type == "wireguard" and fallback_wg is None:
                fallback_wg = (iface_id, iface_obj)

        chosen = exact_match or fallback_wg
        if not chosen:
            raise KeeneticError(
                f"WireGuard-интерфейс «{interface_name}» не найден на роутере Keenetic."
            )

        iface_id, iface_obj = chosen
        pub_key = self._extract_public_key(iface_obj)

        # Some KeeneticOS versions expose public-key on the dedicated interface endpoint
        if not pub_key:
            detail = self._rci_get(f"/rci/show/interface/{iface_id}")
            if isinstance(detail, dict):
                pub_key = self._extract_public_key(detail)
        if not pub_key:
            detail2 = self._rci_get(f"/rci/interface/{iface_id}")
            if isinstance(detail2, dict):
                pub_key = self._extract_public_key(detail2)

        return WireGuardInterfaceInfo(
            interface_id=iface_id,
            description=str(iface_obj.get("description") or iface_id),
            public_key=pub_key,
        )

    def get_peers(self, interface_id: str) -> list[dict[str, Any]]:
        """Read current WireGuard peers for the given interface."""
        data = self._rci_get(f"/rci/interface/{interface_id}/wireguard/peer")
        if not data:
            return []
        if isinstance(data, list):
            return [p for p in data if isinstance(p, dict)]
        if isinstance(data, dict):
            if "key" in data:
                return [data]
            peers: list[dict[str, Any]] = []
            for key_name, val in data.items():
                if isinstance(val, dict):
                    peer = dict(val)
                    peer.setdefault("key", key_name)
                    peers.append(peer)
            return peers
        return []

    def allocate_free_ips(
        self,
        interface_id: str,
        count: int = 2,
        subnet_prefix: str = "10.8.0.",
    ) -> list[str]:
        """Find `count` unused IP addresses in the WireGuard subnet starting from .2."""
        peers = self.get_peers(interface_id)
        used_octets: set[int] = {1}  # Reserve .1 for router server interface

        for peer in peers:
            allow_ips = peer.get("allow-ips")
            entries: list[dict[str, Any]] = []
            if isinstance(allow_ips, dict):
                entries = [allow_ips]
            elif isinstance(allow_ips, list):
                entries = [e for e in allow_ips if isinstance(e, dict)]

            for entry in entries:
                addr = str(entry.get("address") or "").strip()
                if addr.startswith(subnet_prefix):
                    tail = addr[len(subnet_prefix):].split("/")[0]
                    if tail.isdigit():
                        used_octets.add(int(tail))

        allocated: list[str] = []
        for octet in range(2, 255):
            if octet not in used_octets:
                allocated.append(f"{subnet_prefix}{octet}")
                used_octets.add(octet)
                if len(allocated) == count:
                    break

        if len(allocated) < count:
            raise KeeneticError(
                f"В подсети {subnet_prefix}0/24 недостаточно свободных IP-адресов."
            )
        return allocated

    def add_peer(
        self,
        interface_id: str,
        public_key: str,
        description: str,
        ip_address: str,
        keepalive: int = 25,
    ) -> None:
        """Add a WireGuard peer to Keenetic and handle KeeneticOS comment/description variations."""
        path = f"/rci/interface/{interface_id}/wireguard/peer"

        # Try standard KeeneticOS payload with `comment` first, then `description` fallback
        payload_comment = {
            "key": public_key,
            "comment": description,
            "allow-ips": {"address": ip_address, "mask": "255.255.255.255"},
            "keepalive-interval": {"interval": keepalive},
        }
        res = self._rci_post(path, payload_comment)
        err = self._has_rci_error(res)
        if not err:
            return

        # Fallback: some KeeneticOS builds use `description` instead of `comment`
        payload_desc = {
            "key": public_key,
            "description": description,
            "allow-ips": {"address": ip_address, "mask": "255.255.255.255"},
            "keepalive-interval": {"interval": keepalive},
        }
        res2 = self._rci_post(path, payload_desc)
        err2 = self._has_rci_error(res2)
        if err2:
            raise KeeneticError(
                f"Роутер Keenetic отклонил добавление пира «{description}»: {err2}"
            )

    def remove_peer(self, interface_id: str, public_key: str) -> None:
        """Remove a WireGuard peer by its public key."""
        path = f"/rci/interface/{interface_id}/wireguard/peer"
        res = self._rci_post(path, {"key": public_key, "no": True})
        err = self._has_rci_error(res)
        if err:
            raise KeeneticError(f"Не удалось удалить пир WireGuard: {err}")

    def remove_user_peers(self, interface_id: str, username: str) -> int:
        """Remove all WireGuard peers belonging to `username` (e.g., <Login>-PC, <Login>-Phone)."""
        peers = self.get_peers(interface_id)
        prefix = f"{username.lower()}-"
        exact = username.lower()
        removed = 0

        for peer in peers:
            label = str(peer.get("comment") or peer.get("description") or "").strip().lower()
            key = str(peer.get("key") or "").strip()
            if key and (label.startswith(prefix) or label == exact):
                self.remove_peer(interface_id, key)
                removed += 1

        if removed > 0:
            self.save_configuration()
        return removed

    def save_configuration(self) -> None:
        """Persist router configuration so changes survive a reboot."""
        self._rci_post("/rci/system/configuration/save", {})

    def test_connection(self, interface_name: str = "keenetic_server") -> WireGuardInterfaceInfo:
        """Authenticate and locate the WireGuard interface + its server public key."""
        self.authenticate()
        return self.find_wg_interface(interface_name)
