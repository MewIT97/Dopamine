#!/usr/bin/env python3
import os
import sys

out_path = sys.argv[1] if len(sys.argv) > 1 else "Dopamine/UI/DOLicenseSecrets.h"
base_url = os.environ.get("DOPAMINE_LICENSE_BASE_URL", "https://licenses.mewit.vn").strip().rstrip("/")
product = os.environ.get("DOPAMINE_LICENSE_PRODUCT", "dopamine").strip()
token = os.environ.get("DOPAMINE_ENROLL_TOKEN", "").strip()

mask = [
    0x5A, 0xC3, 0x19, 0x87, 0x4E, 0xB2, 0x6D, 0xF1,
    0x33, 0xA8, 0x74, 0x2C, 0xE5, 0x0B, 0x9F, 0x61,
    0x1D, 0xD4, 0x52, 0x8E, 0x3A, 0xC7, 0x45, 0x90,
    0x68, 0xF9, 0x21, 0xB6, 0x7C, 0x0F, 0xE2, 0x4B,
]

token_bytes = token.encode("utf-8")
enc_bytes = [b ^ mask[i % len(mask)] for i, b in enumerate(token_bytes)]

def fmt_array(arr):
    if not arr:
        return "0x00"
    return ", ".join(f"0x{b:02X}" for b in arr)

content = f"""// Auto-generated at build time. Do NOT commit to git.
#pragma once
#import <Foundation/Foundation.h>

#define DO_LICENSE_BASE_URL @"{base_url}"
#define DO_LICENSE_PRODUCT_CODE @"{product}"

static const uint8_t kDOLicenseTokenMask[32] = {{ {fmt_array(mask)} }};
static const uint8_t kDOLicenseTokenEnc[{max(1, len(enc_bytes))}] = {{ {fmt_array(enc_bytes)} }};
static const size_t kDOLicenseTokenLen = {len(enc_bytes)};
"""

os.makedirs(os.path.dirname(out_path), exist_ok=True)
with open(out_path, "w", encoding="utf-8", newline="\n") as f:
    f.write(content)
print(f"Generated {out_path} (url={base_url}, product={product}, token_len={len(enc_bytes)})")
