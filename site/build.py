"""Monta o site em --out: copia os arquivos e troca os {{campos}} do index.html pela última release.

Uso: python3 -I site/build.py --repo dono/projeto --out pasta [--release-json arquivo]
Sem release publicada, os botões levam à página de versões. Com release, arquivo faltando é erro: o site
no ar continua sendo o anterior em vez de ganhar um link quebrado.
"""

import argparse
import html
import json
import os
import pathlib
import re
import shutil
import sys
import urllib.error
import urllib.request

ASSETS = {
    "fedora": r"everydesk-\d+\.\d+\.\d+-\d+\.fc\d+\.x86_64\.rpm",
    "ubuntu": r"everydesk_\d+\.\d+\.\d+_amd64\.deb",
    "android": r"everydesk-\d+\.\d+\.\d+\.apk",
    "windows": r"EveryDesk-Agent-\d+\.\d+\.\d+-x64\.msi",
    "cp": r"everydesk-cp-\d+\.\d+\.\d+\.oci\.tar",
    "kit": r"everydesk-cp-kit-\d+\.\d+\.\d+\.tar\.gz",
    "sums": r"SHA256SUMS",
}
SITE = pathlib.Path(__file__).resolve().parent


def latest_release(repo: str) -> dict | None:
    request = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/releases/latest",
        headers={"Accept": "application/vnd.github+json"},
    )
    if token := os.environ.get("GH_TOKEN"):
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def megabytes(size: int) -> str:
    return f"{max(size / 1_000_000, 0.1):.1f} MB".replace(".", ",")


def fields(repo: str, release: dict | None) -> dict[str, str]:
    home = f"https://github.com/{repo}"
    owner, name = repo.split("/")
    values = {
        "repo": home,
        "site": f"https://{owner.lower()}.github.io/{name}/",
        "releases": f"{home}/releases",
        "version": "",
        "date": "",
    }
    if release is None:
        for key in ASSETS:
            values |= {f"{key}_url": values["releases"], f"{key}_file": "", f"{key}_size": ""}
        values |= {"fedora_file": "everydesk-*.x86_64.rpm", "ubuntu_file": "everydesk_*_amd64.deb"}
        return values

    values["version"] = release["tag_name"].removeprefix("v")
    values["date"] = "/".join(reversed(release["published_at"][:10].split("-")))
    for key, pattern in ASSETS.items():
        found = [a for a in release["assets"] if re.fullmatch(pattern, a["name"])]
        if len(found) != 1:
            sys.exit(f"erro: a release {release['tag_name']} tem {len(found)} arquivos para '{key}' ({pattern})")
        url = found[0]["browser_download_url"]
        if not url.startswith(f"{home}/releases/download/"):
            sys.exit(f"erro: endereço inesperado para '{key}': {url}")
        values |= {f"{key}_url": url, f"{key}_file": found[0]["name"], f"{key}_size": megabytes(found[0]["size"])}
    return values


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--out", required=True, type=pathlib.Path)
    parser.add_argument("--release-json", type=pathlib.Path, help="resposta da API já salva, para testar")
    args = parser.parse_args()
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", args.repo):
        sys.exit("erro: --repo deve ser dono/projeto")

    release = json.loads(args.release_json.read_text()) if args.release_json else latest_release(args.repo)
    values = fields(args.repo, release)
    page = (SITE / "index.html").read_text(encoding="utf-8")
    # {{#release}}…{{/release}} só fica com release publicada; {{^release}}…{{/release}}, só sem ela.
    keep = "#" if release else "^"
    page = re.sub(
        r"\{\{([#^])release\}\}(.*?)\{\{/release\}\}",
        lambda m: m[2] if m[1] == keep else "",
        page,
        flags=re.S,
    )
    page = re.sub(r"\{\{(\w+)\}\}", lambda m: html.escape(values[m[1]]), page)

    args.out.mkdir(parents=True, exist_ok=True)
    shutil.copytree(SITE / "static", args.out / "static", dirs_exist_ok=True)
    (args.out / "index.html").write_text(page, encoding="utf-8")
    print(f"site em {args.out}: {'versão ' + values['version'] if release else 'sem release publicada'}")


if __name__ == "__main__":
    main()
