import asyncio
import base64
import codecs
import datetime
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sys
import tempfile
import textwrap
import time
import urllib.parse
from collections import defaultdict
from contextlib import aclosing, asynccontextmanager
from dataclasses import dataclass
from datetime import timezone
from getpass import getpass
from pathlib import Path
from typing import override

import aiohttp
import click
import socketio
from loguru import logger

import instawow.config
import instawow.ctx.config
import instawow.plugins
from instawow.definitions import ChangelogFormat, Defn, SourceMetadata
from instawow.resolvers import BaseResolver, PkgCandidate
from instawow.results import PkgNonexistent
from instawow.wow_installations import Flavour


APP_VERSION = "1.0.16"
APP_INFO_HEARTBEAT = 900
CLIENT_SIGNATURE_KEY = bytes.fromhex(
    codecs.encode(
        "qq2n30565q09spoprqs97pn42qo0srrq145r060q32306p5294ons23q9nr01s3n",
        "rot_13",
    )
)

AUTH_BASE_URL = (
    "https://id.tradeskillmaster.com/realms/app/protocol/openid-connect"
)
AUTH_CLIENT_ID = "desktop-app"
AUTH_REDIRECT_URI = "http://localhost/auth/callback"
SOCKET_URL = "https://app-backend-sockets.tradeskillmaster.com"
REALM_API_URL = "https://realm-api.tradeskillmaster.com"
USER_REALMS_URL = "https://desktop-backend.tradeskillmaster.com/user-realms"

REGION_KEY_PREFIX = {
    "Retail": "",
    "Wrath": "BCC-",
    "Classic Era": "Classic-",
    "Classic Era - Hardcore": "HC-",
    "Season of Discovery": "SoD-",
    "Classic Era - Fresh": "Fresh-",
    "Forever": "Forever-",
}

FLAVOUR_TO_TSM_GAME_TYPES: dict[Flavour, frozenset[str]] = {
    Flavour.Mainline: frozenset({"retail"}),
    Flavour.VanillaClassic: frozenset({"classic", "anniversary"}),
    Flavour.ForeverClassic: frozenset({"forever"}),
    Flavour.TbcClassic: frozenset({"classic-progression", "anniversary"}),
    Flavour.WrathClassic: frozenset({"classic-progression"}),
    Flavour.TitanClassic: frozenset({"classic-progression"}),
    Flavour.CataClassic: frozenset({"classic-progression"}),
    Flavour.MistsClassic: frozenset({"classic-progression"}),
}

APPDATA_LINE_RE = re.compile(
    r'select\(2, \.\.\.\)\.LoadData\("([^"]+)","([^"]+)",\[\[return (.*)\]\]\)'
    r" --<([^,]+),([^,]+),(\d+)(?:,[^>]*)?>"
)

SUCCESS_SYMBOL = click.style("✓", fg="green")
UNCHANGED_SYMBOL = click.style("·", dim=True)
FAILURE_SYMBOL = click.style("✗", fg="red")


class APIError(Exception):
    pass


@dataclass(slots=True)
class PricingUpdate:
    data_type: str
    key: str
    label: str
    last_modified: int
    url: str
    game_type: str | None = None


def _atomic_write(path: Path, content: str):
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp_path = tmp.name
            tmp.write(content)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def _lua_str(value) -> str:
    return json.dumps("" if value is None else str(value), ensure_ascii=False)


def _format_realm_key(localized_name: str, auction_house_type: str) -> str:
    if auction_house_type.upper() == "ALL":
        return localized_name
    return f"{localized_name}-{auction_house_type.capitalize()}"


def _format_region_key(region: dict) -> str:
    prefix = REGION_KEY_PREFIX.get(region["gameVersion"], "")
    return prefix + region["regionPrefix"].upper()


def _format_age(ts: int, now: float) -> str:
    delta = max(0, int(now - ts))
    if delta < 60:
        return "just now"
    if delta < 3600:
        return f"{delta // 60}m ago"
    if delta < 86400:
        return f"{delta // 3600}h ago"
    return f"{delta // 86400}d ago"


def _parse_pricing_event(
    event: str, payload: dict, realms: dict, regions: dict
) -> PricingUpdate | None:
    if event in ("realm_auctiondb", "realm_shopping"):
        realm = realms.get(payload["realmId"])
        if not realm:
            return None
        region = regions.get(realm["regionId"])
        key = _format_realm_key(
            realm["localizedName"], payload["auctionHouseType"]
        )
        reg = _format_region_key(region) if region else str(realm["regionId"])
        return PricingUpdate(
            payload["stringType"],
            key,
            f"realm:{key}-{reg}",
            int(payload["lastModified"]),
            payload["url"],
            region.get("gameType") if region else None,
        )
    if event == "region_auctiondb":
        region = regions.get(payload["regionId"])
        if not region:
            return None
        key = _format_region_key(region)
        return PricingUpdate(
            payload["stringType"],
            key,
            f"region:{key}",
            int(payload["lastModified"]),
            payload["url"],
            region.get("gameType"),
        )
    return None


def _compute_active_keys(
    user_realms: list[dict], realms: dict, regions: dict
) -> set[tuple[str, str | None]]:
    keys: set[tuple[str, str | None]] = set()
    for ur in user_realms:
        realm = realms.get(ur["realmId"])
        if not realm:
            continue
        region = regions.get(realm["regionId"])
        game_type = region.get("gameType") if region else None
        realm_key = _format_realm_key(
            realm["localizedName"], ur["auctionHouseType"]
        )
        keys.add((realm_key, game_type))
        if region:
            keys.add((_format_region_key(region), game_type))
    return keys


class AppDataFile:
    def __init__(self, path: Path):
        self.path = path
        self.entries: dict[tuple[str, str], tuple[str, int]] = {}
        self.preserved_lines: list[str] = []

    @staticmethod
    def is_installed(addon_dir: Path) -> bool:
        apphelper_dir = addon_dir / "TradeSkillMaster_AppHelper"
        return (apphelper_dir / "AppData.lua").exists() or (
            apphelper_dir / "TradeSkillMaster_AppHelper.lua"
        ).exists()

    @classmethod
    def load(cls, addon_dir: Path):
        apphelper_dir = addon_dir / "TradeSkillMaster_AppHelper"
        path = apphelper_dir / "AppData.lua"
        if not path.exists():
            if not cls.is_installed(addon_dir):
                raise RuntimeError("TSM AppHelper not found")
            path.write_text("")

        appdata = cls(path)
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            m = APPDATA_LINE_RE.fullmatch(line)
            if m and m.group(1) == m.group(4) and m.group(2) == m.group(5):
                appdata.entries[(m.group(1), m.group(2))] = (
                    m.group(3),
                    int(m.group(6)),
                )
            else:
                appdata.preserved_lines.append(line)
        return appdata

    def is_stale(self, data_type: str, key: str, last_modified: int) -> bool:
        existing = self.entries.get((data_type, key))
        return existing is None or existing[1] < last_modified

    def set(self, data_type: str, key: str, data: str, ts: int):
        self.entries[(data_type, key)] = (data, ts)

    def prune(self, keep_keys: set[str]) -> list[tuple[str, str]]:
        removed = [
            entry
            for entry in self.entries
            if entry[1] != "Global" and entry[1] not in keep_keys
        ]
        for entry in removed:
            del self.entries[entry]
        return removed

    def set_app_info(self, app_info: dict, ts: int):
        msg = (app_info or {}).get("message") or {"id": 0, "msg": ""}
        news_items = ",".join(
            "{{title={},content={},timestamp={},link={}}}".format(
                _lua_str(item.get("title")),
                _lua_str(item.get("content")),
                int(item.get("timestamp") or 0),
                _lua_str(item.get("link")),
            )
            for item in ((app_info or {}).get("news") or [])
        )
        msg_lua = "{{id={},msg={}}}".format(
            int(msg.get("id") or 0), _lua_str(msg.get("msg"))
        )
        data = "{{version={},lastSync={},message={},news={{{}}}}}".format(
            _lua_str(APP_VERSION), ts, msg_lua, news_items
        )
        self.set("APP_INFO", "Global", data, ts)

    def save(self):
        lines = [f"{line}\r\n" for line in self.preserved_lines]
        for (t, k), (data, ts) in self.entries.items():
            lines.append(
                f'select(2, ...).LoadData("{t}","{k}",[[return {data}]])'
                f" --<{t},{k},{ts}>\r\n"
            )
        _atomic_write(self.path, "".join(lines))


class TsmClient:
    def __init__(self, email: str, password: str):
        self.email = email
        self.password = password
        self.access_token = ""
        self.refresh_token = ""
        self.user_id = ""
        self._http = aiohttp.ClientSession(raise_for_status=True)

    async def __aenter__(self):
        await self._http.__aenter__()
        return self

    async def __aexit__(self, *exc):
        await self._http.__aexit__(*exc)

    def _set_tokens(self, token_data: dict):
        self.access_token = token_data["access_token"]
        if token_data.get("refresh_token"):
            self.refresh_token = token_data["refresh_token"]
        b64 = self.access_token.split(".")[1]
        payload = json.loads(
            base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
        )
        self.user_id = payload["sub"]

    def _sign_handshake(self) -> str:
        ts_ms = int(time.time() * 1000)
        prefix = f"1:{APP_VERSION}:{ts_ms}:{secrets.token_hex(8)}"
        digest = hmac.new(
            CLIENT_SIGNATURE_KEY,
            f"{prefix}:{self.user_id}".encode(),
            hashlib.sha256,
        ).digest()[:16]
        sig = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        return f"{prefix}:{sig}"

    async def login(self):
        verifier = secrets.token_urlsafe(32)
        challenge = (
            base64.urlsafe_b64encode(
                hashlib.sha256(verifier.encode()).digest()
            )
            .rstrip(b"=")
            .decode()
        )
        auth_url = f"{AUTH_BASE_URL}/auth?" + urllib.parse.urlencode(
            {
                "client_id": AUTH_CLIENT_ID,
                "redirect_uri": AUTH_REDIRECT_URI,
                "response_type": "code",
                "scope": "openid",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        async with self._http.get(auth_url) as resp:
            match = re.search(r'<form[^>]+action="([^"]+)"', await resp.text())
        if not match:
            raise APIError("Unable to locate TSM login form")

        async with self._http.post(
            html.unescape(match.group(1)),
            data={
                "username": self.email,
                "password": self.password,
                "credentialId": "",
            },
            allow_redirects=False,
            raise_for_status=False,
        ) as resp:
            loc = resp.headers.get("Location", "")
            is_redirect = resp.status in (301, 302, 303, 307, 308)
            if not is_redirect or "code=" not in loc:
                raise APIError("TSM authentication failed (check credentials)")

        query = urllib.parse.urlparse(loc).query
        code = urllib.parse.parse_qs(query)["code"][0]
        async with self._http.post(
            f"{AUTH_BASE_URL}/token",
            data={
                "grant_type": "authorization_code",
                "client_id": AUTH_CLIENT_ID,
                "code": code,
                "redirect_uri": AUTH_REDIRECT_URI,
                "code_verifier": verifier,
            },
        ) as resp:
            self._set_tokens(await resp.json())

    async def authenticate(self):
        if self.refresh_token:
            try:
                async with self._http.post(
                    f"{AUTH_BASE_URL}/token",
                    data={
                        "grant_type": "refresh_token",
                        "client_id": AUTH_CLIENT_ID,
                        "refresh_token": self.refresh_token,
                    },
                ) as resp:
                    self._set_tokens(await resp.json())
                return
            except Exception:
                pass
        await self.login()

    async def download_text(self, url: str) -> str:
        async with self._http.get(url) as resp:
            return await resp.text()

    async def _fetch_metadata(self):
        headers = {"Authorization": f"Bearer {self.access_token}"}
        async with (
            self._http.get(
                f"{REALM_API_URL}/v2/realms", headers=headers
            ) as r_resp,
            self._http.get(
                f"{REALM_API_URL}/v2/regions", headers=headers
            ) as reg_resp,
            self._http.get(
                USER_REALMS_URL,
                params={"userIds": self.user_id},
                headers=headers,
            ) as ur_resp,
        ):
            realms = {r["realmId"]: r for r in (await r_resp.json())["items"]}
            regions = {
                r["regionId"]: r for r in (await reg_resp.json())["items"]
            }
            user_realms = (await ur_resp.json())["items"]
        return realms, regions, user_realms

    @asynccontextmanager
    async def _open_socket(self, events: tuple[str, ...]):
        queue: asyncio.Queue = asyncio.Queue()
        sio = socketio.AsyncClient(reconnection=False)
        for ev in events:
            sio.on(ev, lambda p, *_, e=ev: queue.put_nowait((e, p)))
        sio.on("disconnect", lambda: queue.put_nowait(("disconnect", None)))

        await sio.connect(
            SOCKET_URL,
            socketio_path="/socket.io",
            transports=["websocket"],
            headers={"Authorization": self.access_token},
            auth={"c": self._sign_handshake()},
        )
        try:
            yield queue
        finally:
            await sio.disconnect()

    async def _collect_batch(
        self, queue: asyncio.Queue, timeout: float, debounce: float
    ) -> list[tuple[str, dict | None]]:
        events = []
        while True:
            wait = debounce if events else timeout
            try:
                event, payload = await asyncio.wait_for(
                    queue.get(), timeout=wait
                )
            except asyncio.TimeoutError:
                return events
            if event == "disconnect":
                raise APIError("Disconnected by TSM socket server")
            events.append((event, payload))

    async def _iter_session(self, debounce: float, heartbeat: float | None):
        realms, regions, user_realms = await self._fetch_metadata()
        active_keys: set[tuple[str, str | None]] | None = _compute_active_keys(
            user_realms, realms, regions
        )
        app_info = {"message": {"id": 0, "msg": ""}, "news": []}
        timeout = heartbeat if heartbeat is not None else 15.0
        pricing_events = (
            "realm_auctiondb",
            "realm_shopping",
            "region_auctiondb",
            "app_info",
        )
        async with self._open_socket(pricing_events) as queue:
            while True:
                batch = await self._collect_batch(queue, timeout, debounce)
                updates: dict[tuple[str, str], PricingUpdate] = {}
                for event, payload in batch:
                    if not payload:
                        continue
                    if event == "app_info":
                        app_info = payload
                    else:
                        u = _parse_pricing_event(
                            event, payload, realms, regions
                        )
                        if u:
                            updates[(u.data_type, u.key)] = u
                yield list(updates.values()), app_info, active_keys
                active_keys = None

    async def iter_batches(
        self, *, debounce=2.0, heartbeat=None, reconnect=False
    ):
        backoff = 5
        while True:
            connected_at = None
            try:
                await self.authenticate()
                connected_at = time.monotonic()
                if reconnect:
                    logger.info("Connected to TSM live update stream.")
                async with aclosing(
                    self._iter_session(debounce, heartbeat)
                ) as session_stream:
                    async for batch in session_stream:
                        yield batch
                return
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if not reconnect:
                    raise
                logger.error("TSM live sync error: {}", exc)

            if (
                connected_at is not None
                and time.monotonic() - connected_at >= 60
            ):
                backoff = 5
            logger.info("Reconnecting in {} seconds...", backoff)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 60)

    async def addons(self, timeout: float = 15.0) -> dict[str, dict]:
        await self.authenticate()
        addon_list: list[dict] = []
        async with self._open_socket(("addon",)) as queue:
            while True:
                event, payload = await asyncio.wait_for(
                    queue.get(), timeout=timeout
                )
                if event == "disconnect":
                    raise APIError("Disconnected by TSM socket server")
                if not payload:
                    continue
                data = payload.get("data", [])
                if payload.get("isComplete", True):
                    addon_list = list(data)
                    break
                addon_list.extend(data)
        release = [
            a for a in addon_list if a.get("channel") == "release"
        ] or addon_list
        return {a["addon"]: a for a in release}


async def apply_updates(
    client: TsmClient,
    addon_dir: Path,
    updates: list[PricingUpdate],
    app_info: dict,
    active_keys: set[tuple[str, str | None]] | None = None,
    game_types: frozenset[str] | None = None,
) -> tuple[list[PricingUpdate], set[tuple[str, str]]]:
    appdata = AppDataFile.load(addon_dir)
    if active_keys is not None:
        keep = {
            k
            for k, gt in active_keys
            if game_types is None or gt in game_types
        }
        pruned = appdata.prune(keep)
        if pruned:
            pruned_keys = sorted({k for _, k in pruned})
            logger.info("Pruned removed realms/regions: {}", pruned_keys)
    filtered = [
        u
        for u in updates
        if game_types is None or u.game_type in game_types
    ]
    stale = [
        u
        for u in filtered
        if appdata.is_stale(u.data_type, u.key, u.last_modified)
    ]
    if stale:
        bodies = await asyncio.gather(
            *(client.download_text(u.url) for u in stale)
        )
        for u, body in zip(stale, bodies):
            appdata.set(u.data_type, u.key, body, u.last_modified)
    appdata.set_app_info(app_info, int(time.time()))
    appdata.save()
    return filtered, {(u.data_type, u.key) for u in stale}


def format_updates(
    updates: list[PricingUpdate], updated_keys: set[tuple[str, str]]
) -> str:
    now = time.time()
    grouped = defaultdict(list)
    for u in updates:
        grouped[u.label].append(u)
    blocks = []
    for label, items in sorted(grouped.items()):
        has_new = any((u.data_type, u.key) in updated_keys for u in items)
        header_sym = SUCCESS_SYMBOL if has_new else UNCHANGED_SYMBOL
        lines = []
        for u in sorted(items, key=lambda x: x.data_type):
            ts_str = datetime.datetime.fromtimestamp(u.last_modified)
            age = _format_age(u.last_modified, now)
            is_new = (u.data_type, u.key) in updated_keys
            sym = SUCCESS_SYMBOL if is_new else UNCHANGED_SYMBOL
            text = f"{ts_str} ({age}) [{u.data_type.lower()}]"
            if not is_new:
                text = click.style(text, dim=True)
            lines.append(f"  {sym} {text}")
        blocks.append(
            f"{header_sym} {click.style(label, bold=True)}\n"
            + "\n".join(lines)
        )
    return "\n".join(blocks)


def get_tsm_config_path() -> Path:
    return (
        instawow.config.make_plugin_dirs(__name__).config / "credentials.json"
    )


def get_tsm_config() -> dict:
    path = get_tsm_config_path()
    config = json.loads(path.read_text()) if path.exists() else {}
    if "tsm_email" not in config or "tsm_password" not in config:
        raise RuntimeError(
            "TSM is not properly configured. Run `tsm configure` first."
        )
    return config


async def update_config_creds():
    path = get_tsm_config_path()
    email = input("TSM email: ")
    password = getpass("TSM password: ")
    async with TsmClient(email, password) as client:
        try:
            await client.login()
        except APIError as e:
            print(FAILURE_SYMBOL, str(e))
            sys.exit(1)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"tsm_email": email, "tsm_password": password}))


def _get_profiles(
    all_profiles: bool = False,
) -> list[instawow.config.ProfileConfig]:
    if not all_profiles:
        return [instawow.ctx.config.config()]
    global_config = instawow.config.GlobalConfig.read()
    profiles = []
    for name in sorted(
        instawow.config.ProfileConfig.iter_profiles(global_config)
    ):
        profile = instawow.config.ProfileConfig.read(global_config, name)
        if AppDataFile.is_installed(Path(profile.addon_dir)):
            profiles.append(profile)
    if not profiles:
        raise RuntimeError("TSM AppHelper not found in any profile")
    return profiles


async def sync_appdata(all_profiles: bool = False, watch: bool = False):
    config = get_tsm_config()
    profiles = _get_profiles(all_profiles)
    heartbeat = APP_INFO_HEARTBEAT if watch else None
    async with TsmClient(
        config["tsm_email"], config["tsm_password"]
    ) as client:
        async with aclosing(
            client.iter_batches(heartbeat=heartbeat, reconnect=watch)
        ) as stream:
            async for updates, app_info, active_keys in stream:
                synced_any = False
                for profile in profiles:
                    game_types = FLAVOUR_TO_TSM_GAME_TYPES.get(
                        profile.product["flavour"]
                    )
                    filtered, updated = await apply_updates(
                        client,
                        Path(profile.addon_dir),
                        updates,
                        app_info,
                        active_keys,
                        game_types,
                    )
                    if not filtered:
                        continue
                    synced_any = True
                    summary = format_updates(filtered, updated)
                    if watch:
                        prefix = (
                            f"Synced [{profile.profile}]"
                            if all_profiles
                            else "Synced"
                        )
                        logger.info(
                            "{}:\n{}", prefix, textwrap.indent(summary, "  ")
                        )
                    elif all_profiles:
                        print(click.style(f"[{profile.profile}]", bold=True))
                        print(textwrap.indent(summary, "  "))
                    else:
                        print(summary)
                if not watch:
                    break
                if not synced_any:
                    logger.debug("Refreshed APP_INFO heartbeat.")


class TSMResolver(BaseResolver):
    metadata = SourceMetadata(
        id="tsm",
        name="TradeSkillMaster",
        strategies=frozenset(),
        changelog_format=ChangelogFormat.Raw,
        addon_toc_key=None,
    )

    @override
    async def resolve_one(self, defn: Defn, metadata: None) -> PkgCandidate:
        del metadata
        config = get_tsm_config()
        async with TsmClient(
            config["tsm_email"], config["tsm_password"]
        ) as client:
            addons = {k.lower(): v for k, v in (await client.addons()).items()}
        if defn.alias not in addons:
            raise PkgNonexistent
        addon = addons[defn.alias]
        return PkgCandidate(
            id=defn.alias,
            slug=defn.alias,
            name=addon["addon"],
            description=addon["addon"],
            url="https://www.tradeskillmaster.com/",
            download_url=addon["url"],
            date_published=datetime.datetime.now(timezone.utc),
            version=addon["version"],
            changelog_url="data:,",
        )


@click.group()
def tsm():
    pass


@tsm.command()
def configure():
    asyncio.run(update_config_creds())


@tsm.command()
@click.option(
    "--all-profiles",
    is_flag=True,
    help="Sync all configured instawow profiles",
)
def update(all_profiles):
    asyncio.run(sync_appdata(all_profiles=all_profiles, watch=False))


@tsm.command()
@click.option(
    "--all-profiles",
    is_flag=True,
    help="Sync all configured instawow profiles",
)
def run(all_profiles):
    asyncio.run(sync_appdata(all_profiles=all_profiles, watch=True))


@instawow.plugins.hook
def instawow_add_commands():
    return (tsm,)


@instawow.plugins.hook
def instawow_add_resolvers():
    return (TSMResolver,)
