import unittest

from rp import CHALLENGE_SECONDS, ExpiringStore, RelyingParty


class ChallengeTest(unittest.TestCase):
    def test_server_rejects_expired_challenge_before_parsing_credential(self):
        party = RelyingParty()
        now = [0]
        party.challenges = ExpiringStore(lambda: now[0])
        attempt = party.begin("register")["attempt"]
        now[0] += CHALLENGE_SECONDS
        with self.assertRaisesRegex(ValueError, "challenge is expired"):
            party.finish("register", attempt, {})

    def test_login_uses_the_relay_challenge_format(self):
        party = RelyingParty()
        party.credentials[b"test"] = ("test", b"public-key", 0)
        options = party.begin("login")["options"]
        self.assertRegex(options["challenge"], r"^[A-Za-z0-9_-]{43}$")

    def test_store_consumes_challenge_once(self):
        store = ExpiringStore()
        key = store.issue("challenge", CHALLENGE_SECONDS)
        self.assertEqual(store.get(key, consume=True), "challenge")
        self.assertIsNone(store.get(key, consume=True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
