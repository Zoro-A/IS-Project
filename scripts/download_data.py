"""Download the public datasets used by DGA-Guard into data/raw/.

* DGA_domains_dataset (Cucchiarelli et al., 2021): 337,500 DGA domains from
  25 malware families (13,500 each, sourced from the 360 Netlab feed) plus
  337,398 legitimate Alexa domains.
  https://github.com/chrmor/DGA_domains_dataset
* Tranco top-1M list: a current ranking of popular legitimate sites, used
  only for testing false positives on domains the model never trained on.
  https://tranco-list.eu
"""
from pathlib import Path
from urllib.request import urlretrieve

RAW = Path(__file__).resolve().parent.parent / "data" / "raw"
FILES = {
    "dga_domains_full.csv":
        "https://raw.githubusercontent.com/chrmor/DGA_domains_dataset/master/dga_domains_full.csv",
    "tranco_top1m.csv.zip": "https://tranco-list.eu/top-1m.csv.zip",
}

if __name__ == "__main__":
    RAW.mkdir(parents=True, exist_ok=True)
    for name, url in FILES.items():
        dest = RAW / name
        if dest.exists():
            print(f"already present: {dest}")
            continue
        print(f"downloading {url} ...")
        urlretrieve(url, dest)
        print(f"  saved {dest} ({dest.stat().st_size / 1e6:.1f} MB)")
