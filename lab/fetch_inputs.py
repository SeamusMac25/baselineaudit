"""Download the lab inputs: official container image layers and two Debian packages.

This is NOT part of the auditor (the baselineaudit package never touches the
network). It only downloads public files so the lab has real images to audit:

  * debian:trixie-slim, ubuntu:24.04 and alpine:3.21 from Docker Hub's public
    registry (anonymous pull token, linux/amd64 layers, gzip tarballs);
  * openssh-server and sudo .deb files for Debian trixie from deb.debian.org.

Nothing downloaded is executed. Usage:  python lab/fetch_inputs.py
"""

import hashlib
import json
import lzma
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).parent
IMAGES = {"debian-trixie-slim": ("library/debian", "trixie-slim"),
          "ubuntu-24.04": ("library/ubuntu", "24.04"),
          "alpine-3.21": ("library/alpine", "3.21")}
DEBIAN_PACKAGES = ["openssh-server", "sudo"]
MIRROR = "https://deb.debian.org/debian"
ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"])


class _NoAuthOnRedirect(urllib.request.HTTPRedirectHandler):
    """Blob downloads redirect to a CDN that rejects the registry's bearer token."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            new.headers.pop("Authorization", None)
            new.unredirected_hdrs.pop("Authorization", None)
        return new


_OPENER = urllib.request.build_opener(_NoAuthOnRedirect)


def get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    with _OPENER.open(req, timeout=120) as r:
        return r.read(), r.headers


def fetch_image(name, repo, tag):
    out = HERE / "images" / name
    out.mkdir(parents=True, exist_ok=True)
    token = json.loads(get(f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull")[0])["token"]
    hdr = {"Authorization": f"Bearer {token}", "Accept": ACCEPT}
    body, h = get(f"https://registry-1.docker.io/v2/{repo}/manifests/{tag}", hdr)
    index = json.loads(body)
    index_digest = h.get("Docker-Content-Digest", "")
    if "manifests" in index:
        m = next(x for x in index["manifests"]
                 if x.get("platform", {}).get("architecture") == "amd64" and x["platform"].get("os") == "linux")
        manifest = json.loads(get(f"https://registry-1.docker.io/v2/{repo}/manifests/{m['digest']}", hdr)[0])
    else:
        manifest = index
    layers = []
    for i, layer in enumerate(manifest["layers"], 1):
        dest = out / f"layer{i}.tar.gz"
        if not dest.exists():
            data = get(f"https://registry-1.docker.io/v2/{repo}/blobs/{layer['digest']}", hdr)[0]
            assert "sha256:" + hashlib.sha256(data).hexdigest() == layer["digest"], "digest mismatch"
            dest.write_bytes(data)
        layers.append(dest.name)
    (out / "source.txt").write_text(f"{repo}:{tag}\nindex digest: {index_digest}\nlayers: {' '.join(layers)}\n")
    print(f"{name}: {repo}:{tag} {index_digest} ({len(layers)} layer(s))")


def fetch_debs():
    out = HERE / "images" / "debs"
    out.mkdir(parents=True, exist_ok=True)
    idx = lzma.decompress(get(f"{MIRROR}/dists/trixie/main/binary-amd64/Packages.xz")[0]).decode()
    for stanza in idx.split("\n\n"):
        fields = dict(line.split(": ", 1) for line in stanza.splitlines() if ": " in line and not line.startswith(" "))
        if fields.get("Package") in DEBIAN_PACKAGES:
            data = get(f"{MIRROR}/{fields['Filename']}")[0]
            assert hashlib.sha256(data).hexdigest() == fields["SHA256"], "checksum mismatch"
            dest = out / Path(fields["Filename"]).name
            dest.write_bytes(data)
            print(f"deb: {dest.name}")


if __name__ == "__main__":
    for n, (repo, tag) in IMAGES.items():
        fetch_image(n, repo, tag)
    fetch_debs()
    sys.exit(0)
