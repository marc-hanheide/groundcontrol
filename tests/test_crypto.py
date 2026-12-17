import re

import pytest

import satellite as sat
from groundcontrol import crypto, hub as hubmod


def test_otp_alphabet_and_format():
    for _ in range(200):
        otp = crypto.generate_otp()
        assert re.fullmatch("[0-9A-HJKMNP-TV-Z]{8}", otp)          # no I L O U
        assert re.fullmatch(r"[0-9A-Z]{4}-[0-9A-Z]{4}", crypto.format_otp(otp))


@pytest.mark.parametrize("mod", [crypto, sat])
def test_otp_input_normalisation(mod):
    assert mod.normalise_otp("abcd-efgh") == "ABCDEFGH"
    assert mod.normalise_otp(" 0o1i-l234 ") == "00111234"          # Crockford look-alikes
    for bad in ("", "ABCD", "ABCD-EFGHJ", "ABCD-EFG*", "ABCD-EFGU"):
        with pytest.raises(ValueError):
            mod.normalise_otp(bad)


def test_key_derivation_and_both_copies_agree():
    prk = crypto.derive_prk("ABCDEFGH", "box")
    assert len(prk) == 32 and prk == sat.derive_prk("ABCDEFGH", "box")
    assert prk != crypto.derive_prk("ABCDEFGH", "other")           # bound to the name
    assert prk != crypto.derive_prk("ABCDEFGJ", "box")
    cn, sn, sid = "Y25vbmNlMTIzNDU2Nzg5MA==", "c25vbmNlMTIzNDU2Nzg5MA==", "sess1234"
    a = crypto.derive_keys(prk, cn, sn, sid)
    b = sat.derive_keys(prk, cn, sn, sid)
    assert a == b and a[0] != a[1] and re.fullmatch("[0-9a-f]{6}", a[2])
    assert crypto.pair_proof(prk, "box", cn) == sat.pair_proof(prk, "box", cn)
    assert crypto.server_proof(prk, cn, sn) == sat.server_proof(prk, cn, sn)
    assert crypto.derive_keys(prk, cn, sn, "sess9999")[0] != a[0]     # session id is mixed in


def test_message_mac_covers_everything():
    k = b"k" * 32
    base = crypto.message_mac(k, "s", 1, "POST /v1/poll", b"{}")
    assert base == sat.message_mac(k, "s", 1, "POST /v1/poll", b"{}")
    for variant in (crypto.message_mac(b"x" * 32, "s", 1, "POST /v1/poll", b"{}"),
                    crypto.message_mac(k, "t", 1, "POST /v1/poll", b"{}"),
                    crypto.message_mac(k, "s", 2, "POST /v1/poll", b"{}"),
                    crypto.message_mac(k, "s", 1, "POST /v1/event", b"{}"),
                    crypto.message_mac(k, "s", 1, "POST /v1/poll", b"{ }")):
        assert variant != base
    assert crypto.macs_equal(base, base) and not crypto.macs_equal(base, base[:-2] + "xx")


REASON_CASES = [
    ("plain text", "plain text"),
    ("\x1b[31mred\x1b[0m text", "red text"),
    ("\x1b]0;evil title\x07ok", "ok"),
    ("line1\nline2\r\n\ttabbed", "line1 line2 tabbed"),
    ("a\x00b\x07c‮RTL", "abcRTL"),
    ("  many    spaces  ", "many spaces"),
    ("x" * 300, "x" * 199 + "…"),
    (None, ""),
    (5, ""),
]


@pytest.mark.parametrize("mod", [crypto, sat])
@pytest.mark.parametrize("raw,expected", REASON_CASES)
def test_reason_sanitising(mod, raw, expected):
    out = mod.sanitise_reason(raw)
    assert out == expected
    assert len(out) <= 200


def test_hub_otp_lifecycle():
    """Expiry, single use, name binding and the three-failure lockout."""
    import asyncio
    now = [1000.0]

    async def scenario():
        h = hubmod.Hub(clock=lambda: now[0])
        registration_id = "a" * 32

        def register(name):
            assert h.register_pairing(name, registration_id)[0] == 200

        register("box")
        otp = h.request_pairing("box")["otp"].replace("-", "")
        cn = crypto.b64(b"c" * 16)

        def proof(o, name="box"):
            return crypto.pair_proof(crypto.derive_prk(o, name), name, cn)
        assert (await h.complete_pairing("box", "b" * 32, cn, proof(otp), {}))[0] == 404
        # wrong password twice, then the right one still works
        assert (await h.complete_pairing("box", registration_id, cn, proof("AAAAAAAA"), {}))[0] == 401
        assert (await h.complete_pairing("box", registration_id, cn, proof("AAAAAAAA"), {}))[0] == 401
        st, body = await h.complete_pairing("box", registration_id, cn, proof(otp), {"ttl_s": 60})
        assert st == 200 and body["ttl"] == 60
        # single use
        assert (await h.complete_pairing("box", registration_id, cn, proof(otp), {}))[0] == 404
        # third failure invalidates, even the right password afterwards
        h.sessions.clear()
        register("two")
        otp = h.request_pairing("two")["otp"].replace("-", "")
        statuses = [(await h.complete_pairing("two", registration_id, cn, proof("AAAAAAAA", "two"), {}))[0] for _ in range(3)]
        assert statuses == [401, 401, 429]
        assert (await h.complete_pairing("two", registration_id, cn, proof(otp, "two"), {}))[0] == 429
        with pytest.raises(hubmod.HubError):
            h.request_pairing("two")
        # bound to the name: a proof for another name never matches
        register("three")
        otp = h.request_pairing("three")["otp"].replace("-", "")
        assert (await h.complete_pairing("three", registration_id, cn, proof(otp, "box"), {}))[0] == 401
        # expiry includes the time before the OTP is generated
        register("four")
        now[0] += 60
        otp = h.request_pairing("four")["otp"].replace("-", "")
        assert h.request_pairing("four")["otp"].replace("-", "") == otp
        now[0] += 60
        assert (await h.complete_pairing("four", registration_id, cn, proof(otp, "four"), {}))[0] == 404
    asyncio.run(scenario())


def test_pairing_registration_expiry_collisions_and_cancellation():
    now = [1000.0]
    h = hubmod.Hub(clock=lambda: now[0], pairing_timeout=120)
    a, b = "a" * 32, "b" * 32
    with pytest.raises(hubmod.HubError):
        h.request_pairing("box")
    assert h.register_pairing("box", a)[0] == 200
    assert h.list_pairing_requests() == [{"name": "box", "expires_in_s": 120, "state": "waiting"}]
    now[0] += 30
    assert h.register_pairing("box", a)[1]["expires_in_s"] == 90
    assert h.register_pairing("box", b)[0] == 409
    assert h.cancel_pairing("box", b)[0] == 404
    assert h.cancel_pairing("box", a)[0] == 200
    assert h.register_pairing("box", b)[0] == 200
    now[0] += 120
    assert h.list_pairing_requests() == []
    with pytest.raises(hubmod.HubError):
        h.request_pairing("box")


def test_pairing_registration_capacity_expires(monkeypatch):
    now = [0.0]
    h = hubmod.Hub(clock=lambda: now[0], pairing_timeout=2)
    monkeypatch.setattr(hubmod, "MAX_PENDING_PAIRINGS", 1)
    assert h.register_pairing("first", "a" * 32)[0] == 200
    assert h.register_pairing("second", "b" * 32)[0] == 503
    now[0] = 2
    assert h.register_pairing("second", "b" * 32)[0] == 200


def test_pairing_cannot_complete_after_deadline_during_key_derivation(monkeypatch):
    import asyncio
    now = [1000.0]
    h = hubmod.Hub(clock=lambda: now[0], pairing_timeout=2)
    registration_id = "a" * 32
    h.register_pairing("box", registration_id)
    otp = h.request_pairing("box")["otp"].replace("-", "")
    nonce = crypto.b64(b"c" * 16)
    proof = crypto.pair_proof(crypto.derive_prk(otp, "box"), "box", nonce)

    async def delayed_derivation(fn, *args):
        result = fn(*args)
        now[0] += 2
        return result

    monkeypatch.setattr(asyncio, "to_thread", delayed_derivation)
    assert asyncio.run(h.complete_pairing("box", registration_id, nonce, proof, {}))[0] == 404
    assert not h.sessions


@pytest.mark.parametrize("info, survives, ends_after", [
    ({}, 590, 610),                                         # a satellite without the field: 10 minutes
    ({"offline_grace_s": 1800}, 1790, 1810),
    ({"offline_grace_s": 0}, 10 ** 6, None),                # no limit: only ttl and max lifetime end it
    ({"offline_grace_s": "x"}, 590, 610),
])
def test_hub_offline_grace_chosen_by_satellite(info, survives, ends_after):
    import asyncio
    now = [1000.0]

    async def scenario():
        h = hubmod.Hub(clock=lambda: now[0])
        name, registration_id, cn = "box", "a" * 32, crypto.b64(b"c" * 16)
        assert h.register_pairing(name, registration_id)[0] == 200
        otp = h.request_pairing(name)["otp"].replace("-", "")
        proof = crypto.pair_proof(crypto.derive_prk(otp, name), name, cn)
        assert (await h.complete_pairing(name, registration_id, cn, proof, info))[0] == 200
        start = now[0]
        now[0] = start + survives
        assert h.get_session(name) is not None
        if ends_after is not None:
            now[0] = start + ends_after
            assert h.get_session(name) is None
            assert h.sessions[name].end_reason.startswith("satellite offline for ")
    asyncio.run(scenario())
