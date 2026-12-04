#!/usr/bin/env python3
"""Fetch a small, licence-filtered Wikimedia Commons image set for CI tests.

Only CC0 and Public Domain Mark files are accepted. Images are downloaded into
a temporary CI workspace, never committed to the repository.
"""
import hashlib
import json
import os
import pathlib
import random
import sys
import time
import urllib.parse
import urllib.request

API = "https://commons.wikimedia.org/w/api.php"
USER_AGENT = "XWing-ImageContext-CI/1.0 (https://github.com/omm9846/xwing-pqc; security test)"
MAX_BYTES = 25 * 1024 * 1024
TARGET = int(os.environ.get("XWING_IMAGE_COUNT", "4"))
QUERIES = ["landscape", "architecture", "nature", "city", "mountain", "ocean"]
ALLOWED = {"cc0", "cc0 1.0", "public domain mark", "public domain mark 1.0"}
SIGNATURES = {
    ".jpg": lambda b: b.startswith(b"\xff\xd8\xff"),
    ".jpeg": lambda b: b.startswith(b"\xff\xd8\xff"),
    ".png": lambda b: b.startswith(b"\x89PNG\r\n\x1a\n"),
    ".gif": lambda b: b.startswith((b"GIF87a", b"GIF89a")),
    ".webp": lambda b: len(b) >= 12 and b[:4] == b"RIFF" and b[8:12] == b"WEBP",
}

def get_json(url):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read(8 * 1024 * 1024))

def fetch_candidates(query):
    params = {
        "action": "query", "format": "json", "formatversion": "2",
        "generator": "search", "gsrsearch": query + " filetype:bitmap",
        "gsrnamespace": "6", "gsrlimit": "30",
        "prop": "imageinfo", "iiprop": "url|size|mime|extmetadata",
        "iiextmetadatafilter": "LicenseShortName|Artist|Credit|LicenseUrl",
    }
    data = get_json(API + "?" + urllib.parse.urlencode(params))
    return data.get("query", {}).get("pages", [])

def main():
    output = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "image-catalogue")
    output.mkdir(parents=True, exist_ok=True)
    records, seen = [], set()
    queries = QUERIES[:]
    random.SystemRandom().shuffle(queries)
    for query in queries:
        try:
            pages = fetch_candidates(query)
        except Exception as error:
            print("Commons search warning:", type(error).__name__, file=sys.stderr)
            continue
        random.SystemRandom().shuffle(pages)
        for page in pages:
            info_list = page.get("imageinfo") or []
            if not info_list:
                continue
            info = info_list[0]
            meta = info.get("extmetadata") or {}
            license_name = (meta.get("LicenseShortName") or {}).get("value", "").strip()
            if license_name.casefold() not in ALLOWED:
                continue
            url = info.get("url", "")
            mime = info.get("mime", "")
            size = int(info.get("size", 0))
            suffix = pathlib.PurePosixPath(urllib.parse.urlparse(url).path).suffix.lower()
            if not url.startswith("https://upload.wikimedia.org/") or mime not in ("image/jpeg", "image/png", "image/gif", "image/webp"):
                continue
            if suffix not in SIGNATURES or size <= 0 or size > MAX_BYTES or url in seen:
                continue
            seen.add(url)
            try:
                request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
                with urllib.request.urlopen(request, timeout=45) as response:
                    content = response.read(MAX_BYTES + 1)
                if len(content) > MAX_BYTES or not SIGNATURES[suffix](content[:12]):
                    continue
                filename = "commons-%02d%s" % (len(records) + 1, suffix)
                path = output / filename
                path.write_bytes(content)
                artist = (meta.get("Artist") or {}).get("value", "")
                credit = (meta.get("Credit") or {}).get("value", "")
                license_url = (meta.get("LicenseUrl") or {}).get("value", "")
                records.append({
                    "filename": filename,
                    "source": "Wikimedia Commons",
                    "file_page": "https://commons.wikimedia.org/wiki/" + urllib.parse.quote(page.get("title", "").replace(" ", "_")),
                    "download_url": url,
                    "title": page.get("title", ""),
                    "license": license_name,
                    "license_url": license_url,
                    "artist": artist,
                    "credit": credit,
                    "bytes": len(content),
                    "sha256": hashlib.sha256(content).hexdigest(),
                })
                print("Fetched", filename, "|", license_name, "|", len(content), "bytes")
                if len(records) >= TARGET:
                    break
                time.sleep(0.25)
            except Exception as error:
                print("Download warning:", type(error).__name__, file=sys.stderr)
        if len(records) >= TARGET:
            break
    if len(records) < 2:
        raise SystemExit("Could not acquire at least two eligible CC0/Public Domain Mark images from Wikimedia Commons")
    manifest = {
        "schema": "xwing-image-context-ci-manifest-v1",
        "source": "Wikimedia Commons Action API",
        "licence_policy": "Only explicit CC0 or Public Domain Mark metadata is accepted; each file retains its own attribution/source metadata.",
        "images": records,
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("Wrote", len(records), "images to", output)

if __name__ == "__main__":
    main()
