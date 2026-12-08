# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Match a reference URL to a site by the host it names."""

from urllib.parse import urlsplit


def url_in_domain(url: object, domain: str, path: str = "") -> bool:
    """Return True when ``url`` names ``domain`` or a subdomain of it as its host.

    A text search would accept ``https://cisa.gov.example.net/`` as a CISA
    address and ``https://example.net/?to=nvd.nist.gov`` as an NVD one; the
    parsed host rejects both. When ``path`` is given, the URL path must be that
    path or sit below it, so ``/advisories`` accepts ``/advisories/GHSA-...``
    and rejects ``/someone/advisories``. ``url`` may be any JSON value; a value
    that is not a URL string never matches.
    """
    if not isinstance(url, str):
        return False
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname
    except ValueError:
        return False
    if not host:
        return False
    host = host.rstrip(".")
    if host != domain and not host.endswith("." + domain):
        return False
    return not path or parts.path == path or parts.path.startswith(path + "/")
