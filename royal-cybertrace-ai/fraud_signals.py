"""Conservative, explainable brand-lookalike signals for public domain triage.

This module does not label a domain as fraudulent or attribute it to a person.
It only reports string-level indicators for a human investigator to verify.
"""
from difflib import SequenceMatcher
import re
import unicodedata

def _ascii_label(value):
    value = unicodedata.normalize("NFKC", str(value or "")).strip().lower()
    try:
        return value.encode("idna").decode("ascii")
    except UnicodeError:
        return value

def _domain_parts(value):
    raw = str(value or "").strip().lower()
    raw = re.sub(r"^https?://", "", raw)
    host = raw.split("/", 1)[0].split(":", 1)[0].strip(".")
    if not host or len(host) > 253 or "." not in host:
        raise ValueError("Enter a fully qualified public domain, such as example.com.")
    if any(not part or len(part) > 63 for part in host.split(".")):
        raise ValueError("The domain format is not valid.")
    ascii_host = _ascii_label(host)
    if not re.fullmatch(r"[a-z0-9.-]+", ascii_host):
        raise ValueError("The domain contains unsupported characters.")
    return host, ascii_host, ascii_host.split(".")

def assess_brand_lookalike(brand, domain):
    brand = re.sub(r"[^a-z0-9]", "", _ascii_label(brand))
    if len(brand) < 3:
        raise ValueError("Enter a brand name with at least three letters.")
    unicode_host, ascii_host, labels = _domain_parts(domain)
    signals = []
    decoded_labels = []
    for label in labels:
        try:
            decoded_labels.append(label.encode("ascii").decode("idna"))
        except (UnicodeError, UnicodeEncodeError):
            decoded_labels.append(label)

    if any(label.startswith("xn--") for label in labels):
        signals.append({
            "code": "punycode_label",
            "title": "Internationalized domain label",
            "detail": "At least one label uses Punycode. This is common for legitimate international domains, but the displayed characters should be checked carefully."
        })

    registrable_label = labels[-2] if len(labels) >= 2 else labels[-1]
    compact_label = re.sub(r"[^a-z0-9]", "", registrable_label)
    similarity = SequenceMatcher(None, brand, compact_label).ratio()
    if brand in compact_label and compact_label != brand:
        signals.append({
            "code": "brand_in_domain_label",
            "title": "Brand text appears with extra characters",
            "detail": "The main domain label contains the supplied brand name plus additional characters. Confirm the official domain independently."
        })
    elif similarity >= 0.72 and compact_label != brand:
        signals.append({
            "code": "similar_domain_label",
            "title": "Similar-looking domain label",
            "detail": "The main domain label is textually similar to the supplied brand name. Similarity alone does not establish impersonation."
        })

    if any(brand in re.sub(r"[^a-z0-9]", "", label) for label in labels[:-2]):
        signals.append({
            "code": "brand_in_subdomain",
            "title": "Brand text appears only in a subdomain",
            "detail": "A brand-like name appears before the registered domain. The controlling domain is the final registrable-looking label, not the subdomain."
        })

    if re.search(r"[0-9]", compact_label) and any(ch.isalpha() for ch in compact_label):
        signals.append({
            "code": "mixed_letters_digits",
            "title": "Letters and digits are mixed",
            "detail": "The main domain label mixes letters and digits. This is a review cue, not proof of malicious intent."
        })

    if "-" in registrable_label:
        signals.append({
            "code": "hyphenated_label",
            "title": "Hyphenated main domain label",
            "detail": "The main domain label contains hyphens. Many legitimate domains do too; compare it with the brand's published official address."
        })

    if not signals:
        signals.append({
            "code": "no_string_signal",
            "title": "No obvious string-level lookalike signal",
            "detail": "This limited comparison found no configured text pattern. It does not establish that the website is genuine or safe."
        })

    return {
        "brand_provided": brand,
        "submitted_domain": unicode_host,
        "ascii_domain": ascii_host,
        "main_domain_label": registrable_label,
        "signals": signals,
        "signal_count": len(signals),
        "assessment": "REVIEW REQUIRED",
        "limitation": "This is a conservative text-pattern triage aid, not a fraud verdict, domain ownership check, threat-feed match or proof of impersonation. Public suffixes vary; independently confirm the official brand domain and corroborate with provider records."
    }
