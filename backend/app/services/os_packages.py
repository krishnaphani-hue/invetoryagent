"""Operating-system packages: which upstream product an apt/dpkg package is, so NVD's CVEs for that product apply.

A package called 'linux-image-6.8.0-45-generic' or 'libssl3' never matches a CVE by name: NVD files the CVE under
linux:linux_kernel or openssl:openssl. This is a fixed table (code decides, no model): package-name pattern -> the NVD
vendor(s) and product. Only entries whose NVD spelling is certain are listed; a package not in the table keeps the
normal name matching.

Status is never 'vulnerable' for these: a distribution backports security fixes without changing the upstream
version, so NVD's upstream ranges can say a patched package is affected. A version inside a range is 'review' with the
vendor's own advisory to check; a version outside every range is 'ruled_out' (backports only make a package safer).
"""
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class OsPackage:
    pattern: str
    vendors: frozenset[str]   # NVD vendor spellings (normalised: lower case, no punctuation)
    product: str              # NVD product, the word searched for
    names: frozenset[str]     # product spellings accepted on a CVE row (NVD's and CISA's)


def _p(pattern, vendors, product, *extra):
    return OsPackage(pattern, frozenset(vendors), product, frozenset({product.replace("_", ""), *extra}))


OS_PACKAGES = (
    _p(r"^linux-image-(unsigned-)?\d", {"linux"}, "linux_kernel", "kernel"),
    _p(r"^(openssl|libssl\d*(\.\d+)*)$", {"openssl"}, "openssl"),
    _p(r"^(openssh-(server|client|sftp-server)|openssh)$", {"openbsd"}, "openssh"),
    _p(r"^libc6$", {"gnu"}, "glibc"),   # one package per product: libc-bin / libc6-dev share its version and would repeat every finding
    _p(r"^sudo$", {"sudoproject", "toddmiller"}, "sudo"),
    _p(r"^bash$", {"gnu"}, "bash"),
    _p(r"^(curl|libcurl\d*(-gnutls|-nss)?)$", {"haxx"}, "curl"),
    _p(r"^zlib1g$", {"zlib"}, "zlib"),
    _p(r"^apache2$", {"apache"}, "http_server"),
)
_COMPILED = [(re.compile(p.pattern), p) for p in OS_PACKAGES]


def _norm(text: str | None) -> str:
    return re.sub(r"[^a-z0-9]", "", (text or "").lower())


def identify(name: str | None) -> OsPackage | None:
    for rx, pkg in _COMPILED:
        if rx.match(name or ""):
            return pkg
    return None


def row_is_product(pkg: OsPackage, vendor: str | None, product: str | None) -> bool:
    """A CVE row (NVD's or CISA's spelling) names this package's upstream product."""
    return _norm(vendor) in pkg.vendors and _norm(product) in pkg.names


def is_kernel_row(vendor: str | None, product: str | None) -> bool:
    """A CVE row that is about the Linux kernel itself: only a kernel package may match it, never any package that
    merely has 'linux' in its name (linux-libc-dev, linux-firmware, ...)."""
    return row_is_product(OS_PACKAGES[0], vendor, product)


def upstream_version(version: str | None) -> str | None:
    """'1:3.0.13-0ubuntu3.4' -> '3.0.13'; '6.8.0-45.45~24.04.1' -> '6.8.0': epoch and the distribution revision removed."""
    if not version:
        return None
    v = re.sub(r"^\d+:", "", version.strip())
    v = re.split(r"[-+~]", v, maxsplit=1)[0]
    return v or None
