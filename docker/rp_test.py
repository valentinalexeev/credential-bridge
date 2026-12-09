import unittest

from rp import CHALLENGE_SECONDS, MAC_ORIGIN, RP_ID, ExpiringStore, RelyingParty


ORIGIN = f"http://{RP_ID}:8765"
SECOND = f"http://{RP_ID}:8769"


class ChallengeTest(unittest.TestCase):
    def test_server_rejects_expired_challenge_before_parsing_credential(self):
        party = RelyingParty()
        now = [0]
        party.challenges = ExpiringStore(lambda: now[0])
        attempt = party.begin("register", MAC_ORIGIN)["attempt"]
        now[0] += CHALLENGE_SECONDS
        with self.assertRaisesRegex(ValueError, "challenge is expired"):
            party.finish("register", attempt, {}, MAC_ORIGIN)

    def test_login_uses_the_relay_challenge_format(self):
        party = RelyingParty()
        party.credentials[b"test"] = ("test", b"public-key", 0)
        options = party.begin("login", ORIGIN)["options"]
        self.assertRegex(options["challenge"], r"^[A-Za-z0-9_-]{43}$")

    def test_binding_rejects_wrong_origin_pairing_and_expiry(self):
        party = RelyingParty()
        party.credentials[b"test"] = ("test", b"public-key", 0)
        now = [0]
        party.challenges = ExpiringStore(lambda: now[0])
        login = party.begin("login", ORIGIN)
        binding = {
            "attempt": login["attempt"], "challenge": login["options"]["challenge"],
            "siteOrigin": ORIGIN, "binding": "a" * 64,
        }
        with self.assertRaisesRegex(ValueError, "different pairing"):
            party.check_binding(binding)
        with self.assertRaisesRegex(ValueError, "No active challenge for this origin"):
            party.check_binding({**binding, "siteOrigin": SECOND}, claim=True)
        self.assertEqual(party.check_binding(binding, claim=True), {"siteOrigin": ORIGIN})
        with self.assertRaisesRegex(ValueError, "different pairing"):
            party.check_binding({**binding, "binding": "b" * 64}, claim=True)
        with self.assertRaisesRegex(ValueError, "challenge does not match"):
            party.check_binding({**binding, "challenge": "c" * 43})
        now[0] += CHALLENGE_SECONDS
        with self.assertRaisesRegex(ValueError, "No active challenge"):
            party.check_binding(binding)

    def test_store_consumes_challenge_once(self):
        store = ExpiringStore()
        key = store.issue("challenge", CHALLENGE_SECONDS)
        self.assertEqual(store.get(key, consume=True), "challenge")
        self.assertIsNone(store.get(key, consume=True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
