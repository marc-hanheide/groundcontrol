"""Web Push for the remote approval page (docs/remote-approval.md).

The VAPID key pair is generated on first start and kept in the server configuration directory
(mode 0600), never in the repository.  Push payloads carry no command text: only the satellite
name (also as a separate field, so the page can open that satellite's tab).  The page fetches the details itself over the authenticated approver API.
"""
import asyncio
import base64
import json
import logging
import os
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

log = logging.getLogger("groundcontrol.push")

# Only these push services are contacted, so a stored subscription cannot make the server send
# requests to arbitrary hosts (SSRF).  They cover Chrome/Android (FCM), Firefox, Safari/iOS and Edge.
PUSH_HOST_SUFFIXES = ("fcm.googleapis.com", "jmt17.google.com", "push.services.mozilla.com", "push.apple.com",
                      "notify.windows.com")
MAX_SUBSCRIPTIONS = 5


def valid_subscription(sub) -> Optional[dict]:
    """Return a cleaned subscription dict, or None if it is malformed or points elsewhere."""
    if not isinstance(sub, dict):
        return None
    endpoint, keys = sub.get("endpoint"), sub.get("keys")
    if not isinstance(endpoint, str) or len(endpoint) > 2048 or not isinstance(keys, dict):
        return None
    u = urlparse(endpoint)
    host = (u.hostname or "").lower()
    if u.scheme != "https" or u.username or u.password or u.port not in (None, 443):
        return None
    if not any(host == h or host.endswith("." + h) for h in PUSH_HOST_SUFFIXES):
        return None
    p256dh, auth = keys.get("p256dh"), keys.get("auth")
    for v in (p256dh, auth):
        if not isinstance(v, str) or not 8 <= len(v) <= 200 or not all(c.isalnum() or c in "-_=" for c in v):
            return None
    return {"endpoint": endpoint, "keys": {"p256dh": p256dh, "auth": auth}}


class Pusher:
    """Sends notifications for new pending requests.  Disabled without a config directory."""

    def __init__(self, config_dir: Optional[Path], subject: str = "mailto:groundcontrol@localhost"):
        self.subject = subject
        self.vapid = None
        self.public_key: Optional[str] = None
        if config_dir is None:
            return
        try:
            self._load(Path(config_dir).expanduser())
        except Exception as e:   # push is optional: the page still works without it
            log.warning("web push disabled: %s", e)
            self.vapid = self.public_key = None

    def _load(self, config_dir: Path):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from py_vapid import Vapid

        config_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = config_dir / "vapid_private.pem"
        if not path.exists():
            key = ec.generate_private_key(ec.SECP256R1())
            pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(pem)
        key = serialization.load_pem_private_key(path.read_bytes(), None)
        self.vapid = Vapid(key)
        raw = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        self.public_key = base64.urlsafe_b64encode(raw).decode().rstrip("=")

    @property
    def enabled(self) -> bool:
        return self.vapid is not None

    def _send(self, sub: dict, payload: str) -> Optional[int]:
        from pywebpush import WebPushException, webpush
        try:
            webpush(sub, data=payload, vapid_private_key=self.vapid, vapid_claims={"sub": self.subject},
                    ttl=300, timeout=10)
            return None
        except WebPushException as e:
            return e.status_code or 0
        except Exception:
            return 0

    def notify(self, session, name: str):
        """Schedule one notification per subscription (fire and forget) on the running loop."""
        if not self.enabled or not session.push_subs:
            return
        payload = json.dumps({"title": "Groundcontrol", "body": "%s is waiting for your approval" % name, "name": name})
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        for sub in list(session.push_subs):
            fut = loop.run_in_executor(None, self._send, sub, payload)

            def done(f, sub=sub):
                status = f.result()
                if status in (404, 410) and sub in session.push_subs:    # expired subscription
                    session.push_subs.remove(sub)
                elif status is not None:
                    log.info("web push failed with status %s", status)
            fut.add_done_callback(done)
