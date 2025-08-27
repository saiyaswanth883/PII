#!/usr/bin/env python3
"""
detector_full_Venkata_Sai_Yaswanth_Mariyala.py

Usage:
    python3 detector_full_Venkata_Sai_Yaswanth_Mariyala.py input.csv

Input CSV columns: record_id, Data_json
Outputs: redacted_output_Venkata_Sai_Yaswanth_Mariyala.csv
Columns: record_id, redacted_data_json, is_pii

Notes:
- This script implements the PII definitions provided:
  A. Standalone PII: phone(10 digits), aadhar(12 digits), passport (common alnum), upi_id (contains '@'), etc.
  B. Combinatorial PII: name (first+last), email, physical address (address + city + pin_code) — only PII if >=2 appear in same record.
  C. Non-PII: single first name, or a single email alone etc. are NOT PII unless combinatorially paired.
"""

import csv
import json
import re
import sys
from copy import deepcopy

# ------------ Utilities / Patterns ------------
PHONE_PATTERN = re.compile(r'\b(?:\+91[\-\s]?|0)?([6-9]\d{9})\b')  # Indian-like 10-digit assumption
AADHAR_PATTERN = re.compile(r'\b\d{4}\s?\d{4}\s?\d{4}\b')
PASSPORT_PATTERN = re.compile(r'\b[A-PR-WYa-pr-wy][0-9]{6}\b')  # common passport formats (e.g., P1234567)
UPI_PATTERN = re.compile(r'\b[\w.\-]{1,256}@[a-zA-Z]{2,10}\b')  # user@bank
EMAIL_PATTERN = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')
IP_PATTERN = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
PINCODE_PATTERN = re.compile(r'\b\d{6}\b')  # India 6-digit pin
NAME_SPLIT_PATTERN = re.compile(r'\s+')
# Generic device id pattern (alphanumeric longer than 6)
DEVICE_PATTERN = re.compile(r'\b[a-zA-Z0-9\-_:]{8,}\b')

# ------------ Redaction helpers ------------
def mask_phone(phone):
    s = re.sub(r'\D', '', phone or '')
    if len(s) == 10:
        return s[:2] + 'XXXXX' + s[-3:]  # keep first2 and last3 similar to examples (98XXXXX321)
    return '[REDACTED_PII]'

def mask_aadhar(a):
    s = re.sub(r'\D', '', a or '')
    if len(s) == 12:
        return s[:4] + 'XXXX' + s[-4:]
    return '[REDACTED_PII]'

def mask_passport(p):
    if not p: return '[REDACTED_PII]'
    core = p.strip()
    if len(core) <= 3:
        return '[REDACTED_PII]'
    return core[0] + 'X'*(len(core)-2) + core[-1]

def mask_upi(u):
    if '@' in (u or ''):
        local, domain = (u.split('@',1) + [''])[:2]
        local_mask = (local[:2] + 'X'*(max(len(local)-2,1))) if len(local) > 2 else 'X'*len(local)
        return local_mask + '@' + domain
    return '[REDACTED_PII]'

def mask_email(e):
    m = EMAIL_PATTERN.search(e or '')
    if not m:
        return '[REDACTED_PII]'
    email = m.group(0)
    local, domain = email.split('@',1)
    if len(local) <= 2:
        local_mask = 'X'*len(local)
    else:
        local_mask = local[:2] + 'X'*(max(len(local)-2,1))
    return local_mask + '@' + domain

def mask_name_full(name):
    if not name: return '[REDACTED_PII]'
    parts = name.strip().split()
    if len(parts) < 2:
        # single name not considered standalone PII; but mask anyway if asked
        return parts[0][0] + 'X'*(len(parts[0])-1) if parts else '[REDACTED_PII]'
    masked_parts = []
    for p in parts:
        if len(p) <= 1:
            masked_parts.append(p)
        else:
            masked_parts.append(p[0] + 'X'*(len(p)-1))
    return ' '.join(masked_parts)

def mask_address(addr):
    if not addr: return '[REDACTED_PII]'
    # mask digits (pin) and most words, keep maybe city token? Simpler: redact number tokens and mask words
    masked = re.sub(r'\d', 'X', addr)
    # shorten long addresses
    if len(masked) > 80:
        return masked[:80] + '...'
    return masked

# ------------ Detection logic ------------
def detect_standalone_pii(record):
    """Detect standalone PII fields in the flattened record values. Returns set of keys detected."""
    found = set()
    for k, v in record.items():
        if not v:
            continue
        sval = str(v)
        # phone
        if PHONE_PATTERN.search(sval):
            found.add(('phone', k))
        # aadhar
        if AADHAR_PATTERN.search(sval):
            found.add(('aadhar', k))
        # passport
        if PASSPORT_PATTERN.search(sval):
            found.add(('passport', k))
        # upi
        if UPI_PATTERN.search(sval):
            found.add(('upi', k))
        # ip address / device id detection
        if IP_PATTERN.search(sval):
            found.add(('ip_address', k))
        if DEVICE_PATTERN.search(sval) and len(sval) >= 8 and any(c.isalpha() for c in sval) and any(c.isdigit() for c in sval):
            # possible device id
            found.add(('device_id', k))
    return found

def detect_combinatorial_pii(record):
    """Detect combinatorial attributes (list B). Return list of detected attribute names from B."""
    detected = set()

    # Name: full name with both first and last — either 'name' contains 2+ tokens or both first_name & last_name present
    name = record.get('name') or ''
    first_name = record.get('first_name') or ''
    last_name = record.get('last_name') or ''
    if (name and len(NAME_SPLIT_PATTERN.split(name.strip())) >= 2) or (first_name and last_name):
        detected.add('name')

    # Email address
    email = record.get('email') or ''
    if EMAIL_PATTERN.search(email):
        detected.add('email')

    # Physical Address: require address + city + pin_code OR address contains comma + pincode
    address = record.get('address') or ''
    city = record.get('city') or ''
    pin = record.get('pin_code') or ''
    pin_in_addr = bool(PINCODE_PATTERN.search(address))
    if (address and city and pin) or (address and city and pin_in_addr) or (address and PINCODE_PATTERN.search(address)):
        # treat as physical address present
        detected.add('physical_address')

    # Device ID / IP Address: treat as one combinatorial attribute if present in those fields
    if record.get('device_id') or record.get('ip_address'):
        detected.add('device_or_ip')

    return detected

# ------------ Redaction orchestration ------------
def redact_record(record):
    """Return redacted copy of record and boolean is_pii"""
    rec = deepcopy(record)
    standalone = detect_standalone_pii(rec)
    combinatorial = detect_combinatorial_pii(rec)

    # Determine is_pii:
    is_pii_flag = False
    if standalone:
        # presence of any standalone PII makes the record PII
        is_pii_flag = True
    else:
        # combinatorial: only PII if two or more from list B appear
        if len(combinatorial) >= 2:
            is_pii_flag = True

    # Now redact based on findings
    # Redact standalone occurrences first
    for k, v in list(rec.items()):
        if v is None:
            continue
        sv = str(v)
        # phone fields
        if isinstance(v, str) and PHONE_PATTERN.search(sv):
            rec[k] = PHONE_PATTERN.sub(lambda m: mask_phone(m.group(1)), sv)
        # aadhar
        if isinstance(v, str) and AADHAR_PATTERN.search(sv):
            rec[k] = AADHAR_PATTERN.sub(lambda m: mask_aadhar(m.group(0)), sv)
        # passport
        if isinstance(v, str) and PASSPORT_PATTERN.search(sv):
            rec[k] = PASSPORT_PATTERN.sub(lambda m: mask_passport(m.group(0)), sv)
        # upi
        if isinstance(v, str) and UPI_PATTERN.search(sv):
            rec[k] = UPI_PATTERN.sub(lambda m: mask_upi(m.group(0)), sv)
        # ip
        if isinstance(v, str) and IP_PATTERN.search(sv):
            rec[k] = IP_PATTERN.sub('[REDACTED_IP]', sv)
        # device id
        if isinstance(v, str) and DEVICE_PATTERN.search(sv) and (rec.get('device_id') or 'device' in k):
            rec[k] = DEVICE_PATTERN.sub('[REDACTED_DEVICE]', sv)

    # Redact combinatorial fields only if record considered PII (to avoid false positives)
    if is_pii_flag:
        # name: mask only if full name present
        if 'name' in rec and rec['name']:
            # check if name has both parts
            if len(NAME_SPLIT_PATTERN.split(str(rec['name']).strip())) >= 2 or (rec.get('first_name') and rec.get('last_name')):
                rec['name'] = mask_name_full(rec['name'])
        if 'first_name' in rec and 'last_name' in rec and rec['first_name'] and rec['last_name']:
            rec['first_name'] = mask_name_full(rec['first_name'])
            rec['last_name'] = mask_name_full(rec['last_name'])
        # email
        if 'email' in rec and rec['email']:
            rec['email'] = mask_email(rec['email'])
        # physical address (address, city, pin_code)
        if 'address' in rec and rec['address']:
            rec['address'] = mask_address(rec['address'])
        if 'pin_code' in rec and rec['pin_code']:
            rec['pin_code'] = re.sub(r'\d', 'X', str(rec['pin_code']))
        # device_or_ip already redacted in standalone stage

    # As an extra safety: if is_pii_flag and some fields are commonly PII-named, but not yet masked, mask them fully
    if is_pii_flag:
        for key in ['phone', 'aadhar', 'passport', 'upi_id', 'ip_address', 'device_id', 'contact']:
            if key in rec and rec.get(key):
                rec[key] = '[REDACTED_PII]'

    return rec, is_pii_flag

# ------------ CSV I/O ------------
def process_file(input_csv, output_csv):
    with open(input_csv, newline='', encoding='utf-8') as inf, \
         open(output_csv, 'w', newline='', encoding='utf-8') as outf:
        reader = csv.DictReader(inf)
        fieldnames = ['record_id', 'redacted_data_json', 'is_pii']
        writer = csv.DictWriter(outf, fieldnames=fieldnames)
        writer.writeheader()

        for row in reader:
            rid = row.get('record_id') or ''
            data_json = row.get('Data_json') or row.get('data_json') or ''
            try:
                parsed = json.loads(data_json)
            except Exception:
                # fallback: try to treat Data_json as already-parsed or a python dict string
                try:
                    parsed = eval(data_json)
                    if not isinstance(parsed, dict):
                        parsed = {}
                except Exception:
                    parsed = {}

            redacted, is_pii_flag = redact_record(parsed)
            # ensure the redacted JSON is compact and double-quoted for CSV
            redacted_json_str = json.dumps(redacted, ensure_ascii=False)
            writer.writerow({
                'record_id': rid,
                'redacted_data_json': redacted_json_str,
                'is_pii': str(bool(is_pii_flag))
            })

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 detector_full_Venkata_Sai_Yaswanth_Mariyala.py input.csv")
        sys.exit(1)
    input_csv = sys.argv[1]
    output_csv = 'redacted_output_Venkata_Sai_Yaswanth_Mariyala.csv'
    process_file(input_csv, output_csv)
    print("Wrote:", output_csv)

if __name__ == '__main__':
    main()
