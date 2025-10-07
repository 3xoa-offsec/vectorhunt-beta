"""
Security tools integration for VectorHunt AI platform.
Provides unified interface for various security testing tools.
"""

from .core_tools import (
    NmapScanner,
    DNSEnumerator,
    SubdomainFinder,
    SubfinderScanner,
    MetasploitInterface,
    CustomExploitEngine
)

from .cloud_tools import (
    ProwlerScanner,
    TrivyScanner,
    ScoutSuiteScanner,
    KubeHunterScanner,
    CheckovScanner
)

from .http_tools import (
    HTTPAnalyzer,
    WebCrawler,
    BrowserAgent,
    WebExploitFramework
)

from .web_app_tools import (
    GobusterScanner,
    DirsearchScanner,
    DirbScanner,
    FeroxbusterScanner,
    FFUFScanner,
    WaybackURLs,
    GAU,
    HTTPxScanner,
    KatanaScanner,
    HakrawlerScanner,
    NucleiScanner,
    NiktoScanner,
    SQLMapScanner,
    WPScanScanner,
    JaelesScanner,
    DalfoxScanner,
    ArjunScanner,
    ParamSpiderScanner,
    X8Scanner,
    TestsslScanner,
    SSLScanScanner,
    SSLyzeScanner,
    Anew,
    Qsreplace,
    UroScanner,
    WfuzzScanner,
    CommixScanner,
    TplmapScanner,
    WhatwebScanner,
    JWTToolScanner,
    GraphQLVoyagerScanner,
    Wafw00fScanner,
    ZAPScanner
)

from .network_recon_tools import (
    nmap_scan,
    rustscan_scan,
    masscan_scan,
    autorecon_scan,
    amass_scan,
    subfinder_scan,
    fierce_scan,
    dnsenum_scan,
    theharvester_scan,
    arpscan_scan,
    nbtscan_scan,
    rpcclient_scan,
    enum4linux_scan,
    enum4linux_ng_scan,
    smbmap_scan,
    responder_scan,
    netexec_scan,
    nuclei_scan,
    testssl_scan,
)

__all__ = [
    # Core tools
    "NmapScanner",
    "DNSEnumerator",
    "SubdomainFinder",
    "SubfinderScanner",
    "MetasploitInterface",
    "CustomExploitEngine",

    # Cloud tools
    "ProwlerScanner",
    "TrivyScanner",
    "ScoutSuiteScanner",
    "KubeHunterScanner",
    "CheckovScanner",

    # HTTP tools
    "HTTPAnalyzer",
    "WebCrawler",
    "BrowserAgent",
    "WebExploitFramework",

    # Web App tools
    "GobusterScanner",
    "DirsearchScanner",
    "DirbScanner",
    "FeroxbusterScanner",
    "FFUFScanner",
    "WaybackURLs",
    "GAU",
    "HTTPxScanner",
    "KatanaScanner",
    "HakrawlerScanner",
    "NucleiScanner",
    "NiktoScanner",
    "SQLMapScanner",
    "WPScanScanner",
    "JaelesScanner",
    "DalfoxScanner",
    "ArjunScanner",
    "ParamSpiderScanner",
    "X8Scanner",
    "TestsslScanner",
    "SSLScanScanner",
    "SSLyzeScanner",
    "Anew",
    "Qsreplace",
    "UroScanner",
    "WfuzzScanner",
    "CommixScanner",
    "TplmapScanner",
    "WhatwebScanner",
    "JWTToolScanner",
    "GraphQLVoyagerScanner",
    "Wafw00fScanner",
    "ZAPScanner",

    # Network Recon tools
    "nmap_scan",
    "rustscan_scan",
    "masscan_scan",
    "autorecon_scan",
    "amass_scan",
    "subfinder_scan",
    "fierce_scan",
    "dnsenum_scan",
    "theharvester_scan",
    "arpscan_scan",
    "nbtscan_scan",
    "rpcclient_scan",
    "enum4linux_scan",
    "enum4linux_ng_scan",
    "smbmap_scan",
    "responder_scan",
    "netexec_scan",
    "nuclei_scan",
    "testssl_scan",
]