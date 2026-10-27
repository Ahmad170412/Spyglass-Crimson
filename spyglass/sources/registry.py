from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from .base import Source
from .asn import AsnSource
from .axfr import ZoneTransferSource
from .blocklists import BlocklistSource
from .censys import CensysSource
from .commoncrawl import CommonCrawlSource
from .ct import CertificateTransparencySource
from .dns import DnsSource
from .greynoise import GreyNoiseSource
from .http_probe import HttpProbeSource
from .internetdb import InternetDbSource
from .ipinfo import IpinfoSource
from .nmap import NmapSource
from .nuclei import NucleiSource
from .nvd import NvdSource
from .openphish import OpenPhishSource
from .otx import OtxSource
from .passivedns import PassiveDnsSource
from .ptr import PtrSource
from .rdap import RdapSource
from .shodan import ShodanSource
from .spamhaus import SpamhausDropSource
from .subdomains import SubdomainsSource
from .tls import TlsProbeSource
from .tor import TorExitSource
from .urlscan import UrlscanSource
from .wayback import WaybackSource


@dataclass(frozen=True)
class SourceMeta:
    id: str
    label: str
    layer: str
    description: str
    accepts: tuple[str, ...]
    requires_key: bool = False
    implemented: bool = True
    derived_from: tuple[str, ...] = ()
    docs_url: str = ""
    key_env: str | None = None
    requires_binary: str | None = None

    def public(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "layer": self.layer,
            "description": self.description,
            "accepts": list(self.accepts),
            "requires_key": self.requires_key,
            "implemented": self.implemented,
            "derived_from": list(self.derived_from),
            "docs_url": self.docs_url,
            "requires_binary": self.requires_binary,
        }


ADAPTERS: dict[str, type[Source]] = {
    "rdap": RdapSource,
    "dns": DnsSource,
    "passivedns": PassiveDnsSource,
    "ct": CertificateTransparencySource,
    "subdomains": SubdomainsSource,
    "asn": AsnSource,
    "ptr": PtrSource,
    "internetdb": InternetDbSource,
    "wayback": WaybackSource,
    "commoncrawl": CommonCrawlSource,
    "openphish": OpenPhishSource,
    "tor": TorExitSource,
    "spamhaus": SpamhausDropSource,
    "blocklists": BlocklistSource,
    "greynoise": GreyNoiseSource,
    "nvd": NvdSource,
    "shodan": ShodanSource,
    "censys": CensysSource,
    "ipinfo": IpinfoSource,
    "otx": OtxSource,
    "urlscan": UrlscanSource,
    "http": HttpProbeSource,
    "nmap": NmapSource,
    "nuclei": NucleiSource,
    "tls": TlsProbeSource,
    "axfr": ZoneTransferSource,
}

META: tuple[SourceMeta, ...] = (
    SourceMeta(
        id="rdap",
        label="WHOIS / RDAP",
        layer="core",
        description="Registration records",
        accepts=("domain", "ip"),
        docs_url="https://www.iana.org/assignments/rdap/rdap.xhtml",
    ),
    SourceMeta(
        id="dns",
        label="DNS records",
        layer="core",
        description="Records via DoH",
        accepts=("domain",),
        docs_url="https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/",
    ),
    SourceMeta(
        id="passivedns",
        label="Passive DNS",
        layer="core",
        description="Historical answers",
        accepts=("domain", "ip"),
        docs_url="https://www.docs.mnemonic.no/api/services/pdns/01-public_api.html",
    ),
    SourceMeta(
        id="ct",
        label="Certificate logs",
        layer="core",
        description="CT certificate history",
        accepts=("domain",),
        docs_url="https://crt.sh/",
    ),
    SourceMeta(
        id="subdomains",
        label="Subdomains",
        layer="core",
        description="Hostnames from CT logs",
        accepts=("domain",),
        derived_from=("ct",),
        docs_url="https://crt.sh/",
    ),
    SourceMeta(
        id="asn",
        label="ASN & routing",
        layer="core",
        description="Prefix & country",
        accepts=("ip", "asn"),
        docs_url="https://stat.ripe.net/docs/02.data-api/",
    ),
    SourceMeta(
        id="ptr",
        label="Reverse DNS",
        layer="core",
        description="Reverse records",
        accepts=("ip",),
        docs_url="https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/",
    ),
    SourceMeta(
        id="internetdb",
        label="Shodan InternetDB",
        layer="core",
        description="Ports & CVEs",
        accepts=("ip",),
        docs_url="https://internetdb.shodan.io/",
    ),
    SourceMeta(
        id="wayback",
        label="Historical URLs",
        layer="core",
        description="Archived URLs",
        accepts=("domain",),
        docs_url="https://github.com/internetarchive/wayback/tree/master/wayback-cdx-server",
    ),
    SourceMeta(
        id="commoncrawl",
        label="Common Crawl",
        layer="core",
        description="Second web archive",
        accepts=("domain",),
        docs_url="https://index.commoncrawl.org/",
    ),
    SourceMeta(
        id="openphish",
        label="OpenPhish",
        layer="core",
        description="Phishing targets",
        accepts=("domain",),
        docs_url="https://openphish.com/phishing_feeds.html",
    ),
    SourceMeta(
        id="tor",
        label="Tor exits",
        layer="core",
        description="Exit-node check",
        accepts=("ip",),
        docs_url="https://www.torproject.org/",
    ),
    SourceMeta(
        id="spamhaus",
        label="Spamhaus DROP",
        layer="core",
        description="Bad netblocks",
        accepts=("ip",),
        docs_url="https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
    ),
    SourceMeta(
        id="blocklists",
        label="Attack blocklists",
        layer="core",
        description="Attack feeds",
        accepts=("ip",),
        docs_url="https://www.blocklist.de/en/export.html",
    ),
    SourceMeta(
        id="greynoise",
        label="GreyNoise",
        layer="core",
        description="Scanner intel",
        accepts=("ip",),
        docs_url="https://docs.greynoise.io/docs/using-the-greynoise-community-api",
    ),
    SourceMeta(
        id="nvd",
        label="CVE matching",
        layer="core",
        description="Version-matched CVEs",
        accepts=("domain", "ip"),
        derived_from=("nmap", "internetdb"),
        docs_url="https://nvd.nist.gov/developers/vulnerabilities",
    ),
    SourceMeta(
        id="shodan",
        label="Shodan API",
        layer="enrichment",
        description="Banners & services",
        accepts=("ip",),
        requires_key=True,
        implemented=True,
        docs_url="https://developer.shodan.io/api",
        key_env="SPYGLASS_SHODAN_KEY",
    ),
    SourceMeta(
        id="censys",
        label="Censys",
        layer="enrichment",
        description="Host & certificate index",
        accepts=("ip", "domain"),
        requires_key=True,
        implemented=True,
        docs_url="https://search.censys.io/api",
        key_env="SPYGLASS_CENSYS_KEY",
    ),
    SourceMeta(
        id="ipinfo",
        label="IPinfo Lite",
        layer="enrichment",
        description="ASN enrichment",
        accepts=("ip",),
        requires_key=True,
        implemented=True,
        docs_url="https://ipinfo.io/developers",
        key_env="SPYGLASS_IPINFO_TOKEN",
    ),
    SourceMeta(
        id="otx",
        label="AlienVault OTX",
        layer="enrichment",
        description="DNS pivots",
        accepts=("domain", "ip"),
        requires_key=True,
        implemented=True,
        docs_url="https://otx.alienvault.com/api",
        key_env="SPYGLASS_OTX_KEY",
    ),
    SourceMeta(
        id="urlscan",
        label="urlscan.io",
        layer="enrichment",
        description="Page scans",
        accepts=("domain",),
        requires_key=True,
        implemented=True,
        docs_url="https://urlscan.io/docs/api/",
        key_env="SPYGLASS_URLSCAN_KEY",
    ),
    SourceMeta(
        id="http",
        label="HTTP probe",
        layer="aggressive",
        description="One HTTPS request",
        accepts=("domain", "ip"),
        implemented=True,
    ),
    SourceMeta(
        id="nmap",
        label="Port scan",
        layer="aggressive",
        description="Top 100 TCP ports",
        accepts=("domain", "ip"),
        implemented=True,
        docs_url="https://nmap.org/book/man.html",
        requires_binary="nmap",
    ),
    SourceMeta(
        id="nuclei",
        label="Template checks",
        layer="aggressive",
        description="Curated checks",
        accepts=("domain", "ip"),
        implemented=True,
        docs_url="https://docs.projectdiscovery.io/tools/nuclei/overview",
        requires_binary="nuclei",
    ),
    SourceMeta(
        id="tls",
        label="TLS certificate",
        layer="aggressive",
        description="One handshake",
        accepts=("domain", "ip"),
        implemented=True,
        docs_url="https://docs.python.org/3/library/ssl.html",
    ),
    SourceMeta(
        id="axfr",
        label="Zone transfer",
        layer="aggressive",
        description="One AXFR attempt",
        accepts=("domain",),
        implemented=True,
        docs_url="https://datatracker.ietf.org/doc/html/rfc5936",
    ),
)

META_BY_ID = {item.id: item for item in META}


def get_source(source_id: str) -> Source:
    try:
        adapter = ADAPTERS[source_id]
    except KeyError as exc:
        raise KeyError(f"Unknown source: {source_id}") from exc
    return adapter()


def source_meta(source_id: str) -> SourceMeta:
    try:
        return META_BY_ID[source_id]
    except KeyError as exc:
        raise KeyError(f"Unknown source: {source_id}") from exc


def sources_for(
    kind: str, *, layer: str | None = None, include_aggressive: bool = False
) -> list[SourceMeta]:
    """Sources that accept this target kind.

    Aggressive adapters are excluded unless the caller has already checked the
    authorization gate — planning one by accident must not send traffic.
    """
    return [
        item
        for item in META
        if kind in item.accepts
        and item.implemented
        and (layer is None or item.layer == layer)
        and (include_aggressive or item.layer != "aggressive")
    ]


def all_meta() -> Iterable[SourceMeta]:
    return META
