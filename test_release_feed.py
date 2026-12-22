import json
import io
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import release_feed as feed


class Releases(unittest.TestCase):
    def test_channels(self):
        def release(n, preview=True, draft=False):
            return dict(tag_name="cloud-v49.3."+str(n)+("-preview" if preview else ""),
                        prerelease=preview,draft=draft)
        rows=[release(10),release(2),release(50,True,True),release(4,False),
              dict(release(20),prerelease=False),dict(release(21),tag_name="cloud-v49.4.21-preview")]
        for row in rows:
            row["assets"]=[dict(name=row["tag_name"].split("-")[0]+"-"+row["tag_name"][7:].split("-")[0]+".tar.gz")]
        def offered(channel,base):
            with patch.object(feed,"api",return_value=json.dumps(rows)), patch.object(feed,"stage_release",return_value=None) as stage:
                feed.fetch(channel,base,"test","linux-amd64",None,None)
                return [c.args[-2] for c in stage.call_args_list]
        self.assertEqual(offered("preview","49.3.1"),["49.3.2","49.3.10","49.4.21"])
        self.assertEqual(offered("preview","49.3.2"),["49.3.10","49.4.21"])
        self.assertEqual(offered("stable","49.3"),["49.3.4"])
        self.assertEqual(offered("stable","49.4"),[])

    def test_image_bounds(self):
        for raw in (b"abc",b"abcde"):
            with patch.object(feed,"request",return_value=io.BytesIO(raw)), self.assertRaises(ValueError):
                feed.stream_image({"size":4,"id":1},io.BytesIO())

    def test_signed_assets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            private=root/"test.key"
            public=root/"public.pem"
            subprocess.run(["openssl","genpkey","-algorithm","EC","-pkeyopt","ec_paramgen_curve:P-256","-out",private],check=True)
            subprocess.run(["openssl","pkey","-in",private,"-pubout","-out",public],check=True)
            raw=json.dumps(dict(channel="preview",platform="linux-amd64",project="test",
                archive="cloud-49.3.1.tar.gz",bytes=4,sha256=hashlib.sha256(b"test").hexdigest(),
                protocol=1,migration="none",version="49.3.1",**{"from":"49.3"})).encode()
            sig=subprocess.check_output(["openssl","dgst","-sha256","-sign",private],input=raw)
            assets=[dict(id=i,name=name,state="uploaded",size=len(content))
                    for i,(name,content) in enumerate([("release.json",raw),("release.sig",sig),("cloud-49.3.1.tar.gz",b"test")])]
            listing=json.dumps([dict(tag_name="cloud-v49.3.1-preview",draft=False,prerelease=True,assets=assets)])
            def check(payload, project="test"):
                with patch.object(feed,"api",side_effect=[listing,payload,sig]):
                    return feed.fetch("preview","49.3",project,"linux-amd64",public,root)
            with self.assertRaises(subprocess.CalledProcessError):
                check(raw.replace(b"test",b"oops"))
            self.assertIsNone(check(raw,"other"))
            self.assertFalse((root/"cloud-v49.3.1-preview").exists())
            with patch.object(feed,"request",return_value=io.BytesIO(b"test")):
                dest=check(raw)
                self.assertEqual(dest,check(raw))
                (dest/"cloud-49.3.1.tar.gz").write_bytes(b"oops")
                with self.assertRaisesRegex(ValueError,"checksum"):
                    check(raw)


if __name__=="__main__":
    unittest.main()
