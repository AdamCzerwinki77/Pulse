"""Local preview of aggregated Defender Advanced Hunting CSV files."""
import csv
import io
import json
import re
import time
from collections import defaultdict

import inventory

# Defender names of the example catalog. config/defender.local.json adds the company ones.
mapping = {
    '7-zip': '7-Zip',
    'chrome': 'Google Chrome',
    'edge_chromium-based': 'Microsoft Edge',
    'firefox': 'Firefox',
    'git': 'Git',
    'nodejs': 'Node.js',
    'windows_server_2019': 'Windows Server',
}
VENDOR_PRODUCTS = {
    ('microsoft', 'defender_for_endpoint'): 'Microsoft Defender for Endpoint',
    ('microsoft', 'windows_11'): 'Windows 11',
    ('openssl', 'openssl'): 'OpenSSL',
    ('putty', 'putty'): 'PuTTY',
    ('libreoffice', 'libreoffice'): 'LibreOffice',
}
local = inventory.defender_maps()
mapping.update(local['products'])
VENDOR_PRODUCTS.update(local['vendors'])


def product_name(vendor, name):
    # "product_-_details" is one product with a per-installation suffix.
    mapped = VENDOR_PRODUCTS.get((vendor, name)) or VENDOR_PRODUCTS.get((vendor, name.partition('_-_')[0]))
    if mapped:
        return mapped
    if vendor == 'google\\chrome' or (name == 'copilot' and vendor != 'microsoft'):
        return None
    label = name
    for base in local['versioned']:  # the version is part of the name: product_1.2.3
        if re.match(re.escape(base) + r'_\d', name):
            label = base
    for base in local['prefixes']:
        if name.startswith(base + '_'):
            label = base
    if vendor == 'microsoft' and 'microsoft_365' in name and 'android' not in name:
        label = 'microsoft_365'
    return mapping.get(label)

def parse(files):
    if not isinstance(files,list) or not 1 <= len(files) <= 2:
        raise ValueError('Select one or two CSV files.')
    detail = defaultdict(dict)
    summary = {}
    formats = set()
    for text in files:
        if not isinstance(text,str):
            raise ValueError('Expected CSV text.')
        text = text.lstrip('\ufeff')
        header = text.partition('\n')[0]
        sep = max([',',';','\t'],key=header.count)
        reader = csv.DictReader(io.StringIO(text,newline=''),delimiter=sep,strict=True)
        fields = set(reader.fieldnames or [])
        single = 'SoftwareVersion' in fields
        if not {'SoftwareVendor','SoftwareName','Devices'} <= fields or single == ('Versions' in fields):
            raise ValueError('Expected SoftwareVendor, SoftwareName, Devices and SoftwareVersion or Versions.')
        if single in formats:
            raise ValueError('Choose only one file of each type.')
        formats.add(single)
        for row in reader:
            if None in row or None in row.values() or not row['Devices'].isdecimal():
                raise ValueError('Invalid CSV row or device count.')
            pair = (row['SoftwareVendor'].strip().lower(),row['SoftwareName'].strip().lower())
            count = int(row['Devices'])
            if not 0 < count <= 1000000000:
                raise ValueError('Invalid device count.')
            if single:
                version = row['SoftwareVersion'].strip().removeprefix("'")
                if version in detail[pair]:
                    raise ValueError('Duplicate product version.')
                detail[pair][version] = count
            else:
                versions = json.loads(row['Versions'])
                if not isinstance(versions,list) or not all(isinstance(s,str) for s in versions) or pair in summary:
                    raise ValueError('Invalid summary or duplicate product.')
                summary[pair] = (set(versions),count)
    pairs = detail.keys() | summary.keys()
    products = defaultdict(list)
    matched = 0
    for pair in sorted(pairs):
        name = product_name(*pair)
        if not name:
            continue
        versions,total = summary.get(pair,(set(detail[pair]),None))
        if len(formats)==2 and (pair not in summary or set(detail[pair])!=versions):
            raise ValueError('Exports differ for '+name+'. Use the per-version CSV alone or export both again.')
        valid = sorted((v for v in versions if v.lower() not in ('','-','unknown','0.0.0.0')),reverse=True)
        if not valid:
            continue
        if any(len(v)>120 or re.search(r'[,/\x00-\x1f]',v) for v in valid):
            raise ValueError('Unsupported version for '+name)
        counts = {v:detail[pair].get(v) for v in valid}
        if total and max((c or 0 for c in counts.values()))>total:
            raise ValueError('Inconsistent device totals for '+name)
        products[name].append(dict(counts=counts,total=total,complete=len(valid)==len(versions)))
        matched += 1
    if not products:
        raise ValueError('No supported products found.')
    return dict(products=products,matched=matched,rows=len(pairs),at=int(time.time()*1000))

def preview(files):
    try:
        return parse(files)
    except (ValueError,csv.Error,RecursionError):
        return {'error':'Check the CSV headers, version lists and counts. For mismatched exports try the per-version file alone.'}
