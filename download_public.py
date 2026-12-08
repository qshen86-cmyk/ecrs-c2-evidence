"""Download the public datasets that do not require a request form.

Form-gated datasets (UNB CIC, CICAPT, CIC-IDS2017, CIC-DDoS2019, etc.)
must be obtained from their official pages; use ``--list`` for links.

Usage:
    python download_public.py --list
    python download_public.py --dataset cidds001 --extract
    python download_public.py --dataset cidds001,cidds002,ugr_feature --extract
"""
from __future__ import annotations

import argparse
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PUBLIC = {
    'cidds001': {
        'url': 'https://www.hs-coburg.de/wp-content/uploads/2024/11/CIDDS-001.zip',
        'dest': 'data/external_public/cidds001_download/CIDDS-001.zip',
    },
    'cidds002': {
        'url': 'https://www.hs-coburg.de/wp-content/uploads/2024/11/CIDDS-002.zip',
        'dest': 'data/external_public/cidds002_download/CIDDS-002.zip',
    },
    'ugr_feature': {
        'url': 'https://github.com/josecamachop/UGR16_FeatureData/archive/refs/heads/main.zip',
        'dest': 'data/external_public/ugr16_feature/UGR16_FeatureData-main.zip',
    },
}
FORM_GATED = {
    'CIC-DDoS2019': 'https://www.unb.ca/cic/datasets/ddos-2019.html',
    'CIC-IDS2017': 'https://www.unb.ca/cic/datasets/ids-2017.html',
    'CICAPT-IIoT2024': 'https://www.unb.ca/cic/datasets/iiot-dataset-2024.html',
    'CICIoT2023': 'https://www.unb.ca/cic/datasets/iotdataset-2023.html',
    'TON-IoT': 'https://research.unsw.edu.au/projects/toniot-datasets',
}
DIRECT_PAGES = {
    'UWF ZeekData': 'https://datasets.uwf.edu/',
    'CTU-13': 'https://www.stratosphereips.org/datasets-ctu13',
    'CTU-IDSEVAL-6': 'https://zenodo.org/records/21027042',
    'IoT-23 / CTU-34': 'https://www.stratosphereips.org/datasets-iot23',
    'IoT-SFC': 'https://data.mendeley.com/datasets/j9xffc2psb',
    'AIT-NDS': 'https://zenodo.org/records/6610488',
    'Data4Cyber': 'https://zenodo.org/records/19965384',
    'MAWI': 'https://mawi.wide.ad.jp/mawi/',
}


def safe_extract(zip_path: Path, out_dir: Path):
    out_dir = out_dir.resolve()
    with zipfile.ZipFile(zip_path) as z:
        for member in z.infolist():
            target = (out_dir / member.filename).resolve()
            if not str(target).startswith(str(out_dir) + str(Path.sep)):
                raise RuntimeError(f'unsafe zip member: {member.filename}')
        z.extractall(out_dir)


def download(name: str, extract: bool):
    spec = PUBLIC[name]
    dest = ROOT / spec['dest']
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.exists():
        print(f'downloading {name} -> {dest}')
        urllib.request.urlretrieve(spec['url'], dest)
    else:
        print(f'using existing {dest}')
    if extract and dest.suffix.lower() == '.zip':
        out_dir = dest.parent / 'extracted'
        out_dir.mkdir(parents=True, exist_ok=True)
        safe_extract(dest, out_dir)
        print(f'extracted -> {out_dir}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--list', action='store_true')
    ap.add_argument('--dataset', default='')
    ap.add_argument('--extract', action='store_true')
    args = ap.parse_args()

    if args.list or not args.dataset:
        print('Public direct downloads:')
        for k, v in PUBLIC.items():
            print(f'  {k}: {v["url"]}')
        print('\nDirect dataset pages:')
        for k, v in DIRECT_PAGES.items():
            print(f'  {k}: {v}')
        print('\nForm-gated (open the page and request access):')
        for k, v in FORM_GATED.items():
            print(f'  {k}: {v}')
        return

    names = [x.strip() for x in args.dataset.split(',') if x.strip()]
    unknown = [x for x in names if x not in PUBLIC]
    if unknown:
        print(f'unknown dataset(s): {unknown}; use --list', file=sys.stderr)
        sys.exit(1)
    for name in names:
        download(name, args.extract)


if __name__ == '__main__':
    main()
