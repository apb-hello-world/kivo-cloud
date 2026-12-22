"""Disposable factor state checks. Never touch the configured Cloud database."""
import os
import tempfile
from pathlib import Path
import pyotp
import cloud
import factors


def test():
    with tempfile.TemporaryDirectory() as tmp:
        cloud.DB = str(Path(tmp)/"fixture.db")
        os.environ.pop("KIVO_MFA_KEY_FILE", None)
        cloud.initialize()
        now = 1800000000
        with cloud.database() as db:
            db.execute("INSERT INTO accounts VALUES ('test', 1000)")
            db.execute("INSERT INTO credentials VALUES ('session','test','desktop',NULL)")
            secret = factors.begin(db, "test", "session", now)["secret"]
            totp = pyotp.TOTP(secret)
            assert not factors.enabled(db,"test")
            assert factors.verify(db,"test",{},now,"other")==410
            assert factors.verify(db,"test",{},now+601,"session")==410
            assert factors.verify(db,"test",{"factor":totp.at(now)},now,"session")==0
            codes = factors.issue(db,"test")["codes"]
            assert factors.verify(db,"test",{},now)==428
            assert factors.verify(db,"test",{"factor":totp.at(now)},now)==422
            for _ in range(4):
                assert factors.verify(db,"test",{"factor":"invalid"},now)==422
            assert factors.verify(db,"test",{"factor":codes[0]},now)==429
            assert factors.status(db,"test")["remaining"]==10
            assert factors.verify(db,"test",{"factor":codes[0]},now+301)==0
            assert factors.verify(db,"test",{"factor":codes[0]},now+301)==422
            path = factors.key_path(db)
        cloud.initialize()
        with cloud.database() as db:
            assert factors.verify(db,"test",{"factor":totp.at(now+330)},now+330)==0
            assert factors.status(db,"test")["remaining"]==9
        path.rename(path.with_suffix(".saved"))
        try:
            cloud.initialize()
        except FileNotFoundError:
            assert not path.exists()
        else:
            raise AssertionError("Missing key was silently replaced")
        print("PASS session binding, expiry, replay, throttling, restart, missing key")


if __name__ == "__main__":
    test()
