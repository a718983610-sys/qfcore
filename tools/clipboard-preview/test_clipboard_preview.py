import json
import struct
import unittest
import zlib
from clipboard_preview import MAX_BATCH, MAX_FILE, MAX_FILES, MAX_PIXELS, MAX_PNG, file_list_preview, image_preview


def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def png(w=1, h=1, raw=b"\0\0\x11\x22\xff", extra=b"", end=True):
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w,h,8,6,0,0,0))
            + extra + chunk(b"IDAT", zlib.compress(raw)) + (chunk(b"IEND", b"") if end else b""))


class Preview(unittest.TestCase):
    def test_explicit(self):
        for f, data in [(image_preview, png()), (file_list_preview, [("a", 0)])]:
            for flag in [False, None, 1]:
                with self.subTest(flag=flag), self.assertRaises(PermissionError): f(data, enabled=flag)

    def test_image(self):
        img=png()
        self.assertEqual(image_preview(img, enabled=True), {"format":"image/png","width":1,"height":1,"size":len(img)})

    def test_png_rejects(self):
        bad=[b"",b"not PNG",png()+b"x",png(end=False),png(0),png(MAX_PIXELS+1),png(raw=b""),png(raw=b"X"*1000),
             png(raw=b"\5\0\0\0\0"), png(extra=chunk(b"tEXt",b"foo")), png()[:-1]+b"x", b"x"*(MAX_PNG+1)]
        for i,img in enumerate(bad):
            with self.subTest(case=i), self.assertRaises(ValueError): image_preview(img, enabled=True)

    def test_names_and_roundtrip(self):
        d=file_list_preview([("cafe\u0301.txt",5),("示例.png",17)],enabled=True)
        self.assertEqual(d["files"][0], {"display_name":"café.txt","declared_size":5})
        self.assertEqual((d["count"],d["declared_bytes"]), (2,22))
        self.assertEqual(json.loads(json.dumps(d)),d)

    def test_reject_names(self):
        for name in ["../a","C:\\a","/a","a/b","a\x00b","a\u202eb","NUL.txt","COM¹.txt","ＣＯＮ.txt",
                     ".hidden","a ","a..","a:stream","", "文件"*80]:
            with self.subTest(name=name), self.assertRaises(ValueError): file_list_preview([(name,0)],enabled=True)

    def test_duplicates_and_limits(self):
        for bad in [[], [("A",1),("a",2)], [("café",1),("cafe\u0301",2)], [("a",True)],
                    [("a",-1)], [("a",MAX_FILE+1)], [("a",MAX_FILE),("b",MAX_FILE),("c",1)],
                    [(str(i),0) for i in range(MAX_FILES+1)]]:
            with self.subTest(bad=bad), self.assertRaises(ValueError): file_list_preview(bad,enabled=True)
        self.assertEqual(file_list_preview([("a",MAX_FILE),("b",MAX_FILE)],enabled=True)["declared_bytes"],MAX_BATCH)


if __name__=="__main__": unittest.main()
