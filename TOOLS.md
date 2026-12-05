# 🧰 The Tool Catalog

Every tool worth knowing, grouped by phase, de-duplicated, and tagged.
This is the *breadth* reference — `ARSENAL.md` is the *depth* (payloads, oneliners,
submission rules), and `bounty_recon.py` automates a large slice of it.

The curated phases (0–21) are the tools worth reaching for first; the
[**Appendix**](#-appendix--full-merge-from-the-community-awesome-lists) then folds in
*everything* from four community awesome-lists (275+ more, de-duplicated) for completeness.

**Legend** &nbsp; ⭐ = modern default / most-used &nbsp; 🧩 = Burp/browser extension &nbsp; 💤 = useful but low maintenance (verify before relying)

> Install the whole modern stack in one go: see [§ One-shot install](#-one-shot-install) at the bottom.

---

## 📑 Index

| Phase | Jump |
|---|---|
| 0 · Scope & program data | [link](#0--scope--program-data) |
| 1 · Subdomain enumeration | [link](#1--subdomain-enumeration) |
| 2 · DNS, permutation & resolving | [link](#2--dns-permutation--resolving) |
| 3 · Port scanning & network | [link](#3--port-scanning--network) |
| 4 · Live hosts, tech & TLS fingerprint | [link](#4--live-hosts-tech--tls-fingerprint) |
| 5 · Screenshots / visual triage | [link](#5--screenshots--visual-triage) |
| 6 · URL & JS harvesting | [link](#6--url--js-harvesting) |
| 7 · Content & API discovery | [link](#7--content--api-discovery) |
| 8 · Parameter discovery | [link](#8--parameter-discovery) |
| 9 · URL list wrangling (tomnomnom stack) | [link](#9--url-list-wrangling-the-tomnomnom-stack) |
| 10 · Secrets, JS & git exposure | [link](#10--secrets-js--git-exposure) |
| 11 · Vulnerability scanners | [link](#11--vulnerability-scanners) |
| 12 · Per-class exploitation | [link](#12--per-class-exploitation) |
| 13 · Cloud, buckets & origin-IP | [link](#13--cloud-buckets--origin-ip) |
| 14 · Subdomain takeover | [link](#14--subdomain-takeover) |
| 15 · Auth: JWT / OAuth / SSO | [link](#15--auth-jwt--oauth--sso) |
| 16 · Proxies & interception | [link](#16--proxies--interception) |
| 17 · Monitoring & continuous recon | [link](#17--monitoring--continuous-recon) |
| 18 · Mobile & thick client | [link](#18--mobile--thick-client) |
| 19 · Automation frameworks | [link](#19--automation-frameworks) |
| 20 · AI-assisted | [link](#20--ai-assisted) |
| 21 · Wordlists & payloads | [link](#21--wordlists--payloads) |
| 📚 · Appendix: full awesome-list merge | [link](#-appendix--full-merge-from-the-community-awesome-lists) |

---

## 0 · Scope & program data
| Tool | Repo | What it does |
|---|---|---|
| ⭐ bbscope | `sw33tLie/bbscope` | Pull in-scope targets from H1/Bugcrowd/Intigriti/YesWeHack/Immunefi |
| bounty-targets-data | `arkadiyt/bounty-targets-data` | Hourly dumps of all public program scopes |
| Hacker-Scoper | `ItsIgnacioPortal/Hacker-Scoper` | Filter a URL/IP list down to in-scope only |
| BigBountyRecon | `Viralmaniar/BigBountyRecon` | 58 Google-dork launchers for initial recon |

## 1 · Subdomain enumeration
**Passive first, then resolve + brute. Run several, `anew` into one list.**

| Tool | Repo | Notes |
|---|---|---|
| ⭐ subfinder | `projectdiscovery/subfinder` | Passive, ~58 sources; add API keys for depth |
| ⭐ amass | `owasp-amass/amass` | Passive + active, CT logs, ASN mapping (the heavy one) |
| ⭐ bbot | `blacklanternsecurity/bbot` | Recursive multi-stage scanner (recon → modules) |
| assetfinder | `tomnomnom/assetfinder` | Quick first-pass |
| Findomain | `Findomain/Findomain` | Fast cross-platform enumerator |
| chaos-client | `projectdiscovery/chaos-client` | ProjectDiscovery's free CT/subdomain dataset |
| github-subdomains | `gwen001/github-subdomains` | Subdomains mined from GitHub code search |
| gitlab-subdomains | `gwen001/gitlab-subdomains` | Same, for GitLab |
| csprecon | `edoardottt/csprecon` | Pull domains out of `Content-Security-Policy` headers |
| cero | `glebarez/cero` | Scrape hostnames from TLS certs on an IP range |
| shosubgo | `incogbyte/shosubgo` | Subdomains via Shodan API |
| subdominator | `RevoltSecurities/Subdominator` | Fast passive enum |
| Sublist3r 💤 | `aboul3la/Sublist3r` | Classic; slower, fewer sources now |
| Knockpy 💤 | `guelfoweb/knock` | Wordlist DNS enum |

## 2 · DNS, permutation & resolving
| Tool | Repo | Notes |
|---|---|---|
| ⭐ dnsx | `projectdiscovery/dnsx` | Fast multi-type DNS toolkit (resolve, CNAME, probe) |
| ⭐ puredns | `d3mondev/puredns` | Resolve + brute with wildcard filtering (massdns wrapper) |
| ⭐ alterx | `projectdiscovery/alterx` | DSL-driven permutation wordlists |
| massdns | `blechschmidt/massdns` | High-perf stub resolver (bulk) |
| shuffledns | `projectdiscovery/shuffledns` | massdns wrapper, wildcard-aware brute |
| gotator | `Josue87/gotator` | Permutation generator |
| dnsgen | `AlephNullSK/dnsgen` | Name permutations from a seed list |
| ripgen | `resyncgg/ripgen` | Fast Rust permutations |
| hakrevdns | `hakluke/hakrevdns` | Mass reverse DNS |

## 3 · Port scanning & network
| Tool | Repo | Notes |
|---|---|---|
| ⭐ naabu | `projectdiscovery/naabu` | Fast Go SYN/CONNECT scanner, feeds httpx |
| ⭐ nmap | `nmap/nmap` | Deep service/version + NSE scripts |
| masscan | `robertdavidgraham/masscan` | Internet-scale async SYN |
| RustScan | `RustScan/RustScan` | Fast front-end, hands ports to nmap |
| naabu→nmap | — | Common combo: naabu for speed, nmap `-sV` on the hits |
| nrich | `shodan-public/nrich` (GitLab) | Annotate IPs with open ports/CVEs via Shodan |
| asnmap | `projectdiscovery/asnmap` | ASN → CIDR ranges |
| mapcidr | `projectdiscovery/mapcidr` | CIDR/subnet math on lists |
| cut-cdn | `ImAyrix/cut-cdn` | Strip CDN IPs before scanning origins |

## 4 · Live hosts, tech & TLS fingerprint
| Tool | Repo | Notes |
|---|---|---|
| ⭐ httpx | `projectdiscovery/httpx` | Probe live hosts, status/title/tech/hash — the hub |
| ⭐ tlsx | `projectdiscovery/tlsx` | TLS grabber (SANs, issuer, expiry) |
| whatweb | `urbanadventurer/whatweb` | Tech fingerprinting |
| webanalyze | `rverton/webanalyze` | Mass Wappalyzer-style detection |
| wafw00f | `EnableSecurity/wafw00f` | Identify the WAF vendor |
| cdncheck | `projectdiscovery/cdncheck` | Flag CDN/WAF/cloud behind an IP |
| graphw00f | `dolevf/graphw00f` | Fingerprint the GraphQL engine |
| fingerprintx | `praetorian-inc/fingerprintx` | Service ID on arbitrary open ports |
| MurMurHash | `Viralmaniar/MurMurHash` | Favicon hash → pivot to sibling hosts |

## 5 · Screenshots / visual triage
| Tool | Repo | Notes |
|---|---|---|
| ⭐ gowitness | `sensepost/gowitness` | Chrome-headless screenshots at scale |
| aquatone 💤 | `michenriksen/aquatone` | Classic visual attack-surface grid |
| EyeWitness | `FortyNorthSecurity/EyeWitness` | Screens + headers + default-cred hints |
| eyeballer | `BishopFox/eyeballer` | ML triage of "which screenshot matters" |
| Depix | `beurtschipper/Depix` | Recover text from pixelated redactions |

## 6 · URL & JS harvesting
| Tool | Repo | Notes |
|---|---|---|
| ⭐ katana | `projectdiscovery/katana` | Active crawler, JS-aware, headless mode |
| ⭐ gau | `lc/gau` | Known URLs from Wayback + OTX + CommonCrawl |
| ⭐ waymore | `xnl-h4ck3r/waymore` | gau on steroids — more archives, downloads responses |
| waybackurls | `tomnomnom/waybackurls` | Minimal Wayback fetcher |
| hakrawler | `hakluke/hakrawler` | Fast lightweight crawler |
| gospider | `jaeles-project/gospider` | Go spider, forms + sitemaps |
| urlfinder | `projectdiscovery/urlfinder` | Passive URL gathering |
| getJS | `003random/getJS` | Pull every `<script src>` |
| ⭐ jsluice | `BishopFox/jsluice` | Extract URLs/paths/secrets from JS *by AST usage* (low-FP) |
| LinkFinder | `GerbenJavado/LinkFinder` | Regex endpoints in JS |
| xnLinkFinder | `xnl-h4ck3r/xnLinkFinder` | Endpoints + params + target wordlist |
| wakaru | `pionxzh/wakaru` | Un-bundle/decompile webpack JS for reading |
| jsmon | `robre/jsmon` | Diff JS files over time (new endpoints appear here) |

## 7 · Content & API discovery
| Tool | Repo | Notes |
|---|---|---|
| ⭐ ffuf | `ffuf/ffuf` | The fuzzer — dirs, vhosts, params, with `-ac` |
| ⭐ feroxbuster | `epi052/feroxbuster` | Recursive content discovery (Rust) |
| ⭐ kiterunner | `assetnote/kiterunner` | API route brute using real request schemas |
| dirsearch | `maurosoria/dirsearch` | Python path scanner |
| gobuster | `OJ/gobuster` | dir/dns/vhost/s3 modes |
| wfuzz 💤 | `xmendez/wfuzz` | Flexible classic fuzzer |
| uncover | `projectdiscovery/uncover` | Query Shodan/Censys/Fofa for exposed hosts |
| cariddi | `edoardottt/cariddi` | Crawl + flag endpoints/secrets/keys in one pass |

## 8 · Parameter discovery
| Tool | Repo | Notes |
|---|---|---|
| ⭐ Arjun | `s0md3v/Arjun` | HTTP param discovery per endpoint |
| ⭐ x8 | `Sh1Yo/x8` | Hidden param brute (Rust, fast) |
| ParamSpider | `devanshbatham/ParamSpider` | Params from web archives |
| 🧩 param-miner | `PortSwigger/param-miner` | Burp — unlinked params & cache-key probing |
| qsfuzz | `ameenmaali/qsfuzz` | Rule-based query-string fuzzing |

## 9 · URL list wrangling (the tomnomnom stack)
*The glue that keeps pipelines clean and false-positive-free.*

| Tool | Repo | Notes |
|---|---|---|
| ⭐ anew | `tomnomnom/anew` | Append only new lines (idempotent pipelines) |
| ⭐ gf | `tomnomnom/gf` | Named grep patterns (`gf xss`, `gf ssrf`, `gf redirect`) |
| ⭐ qsreplace | `tomnomnom/qsreplace` | Swap every param value for a payload |
| ⭐ uro | `s0md3v/uro` | De-dup near-identical URLs (kills noise) |
| unfurl | `tomnomnom/unfurl` | Explode URLs into parts (domains, paths, params) |
| gf-patterns | `1ndianl33t/Gf-Patterns` | Big community pattern pack for `gf` |
| interactsh | `projectdiscovery/interactsh` | Self-hostable OOB callback server |
| notify | `projectdiscovery/notify` | Pipe results to Slack/Discord/Telegram |
| CyberChef | `gchq/CyberChef` | Encode/decode/crypto swiss-army (browser) |

## 10 · Secrets, JS & git exposure
| Tool | Repo | Notes |
|---|---|---|
| ⭐ trufflehog | `trufflesecurity/trufflehog` | Secret scan with **verification** (low-FP) — git, S3, filesystem |
| ⭐ noseyparker | `praetorian-inc/noseyparker` | Very fast secret scan over text + git history |
| gitleaks | `gitleaks/gitleaks` | Regex+entropy secret scanner / pre-commit |
| SecretFinder | `m4ll0k/SecretFinder` | Keys/tokens/JWTs in JS |
| keyhacks | `streaak/keyhacks` | *How to validate* a leaked key (prove impact) |
| gitGraber | `hisxo/gitGraber` | Real-time GitHub monitoring for your keywords |
| GitHound | `tillson/git-hound` | GitHub code search for exposed keys via dorks |
| GitTools | `internetwache/GitTools` | Dump + rebuild an exposed `.git/` |
| git-dumper | `arthaud/git-dumper` | Pull a `.git` from a website |
| gato | `praetorian-inc/gato` | GitHub Actions / self-hosted-runner attack |
| zizmor | `zizmorcore/zizmor` | Static analysis of GitHub Actions workflows |

## 11 · Vulnerability scanners
| Tool | Repo | Notes |
|---|---|---|
| ⭐ nuclei | `projectdiscovery/nuclei` | Template engine — CVEs, misconfigs, takeovers, **DAST mode** |
| ⭐ nuclei-templates | `projectdiscovery/nuclei-templates` | The community template library |
| 🧩 backslash-powered-scanner | `PortSwigger/backslash-powered-scanner` | Finds *unknown* injection classes in Burp |
| jaeles | `jaeles-project/jaeles` | Signature-based web scanner |
| nikto 💤 | `sullo/nikto` | Old-school server scanner |
| wpscan | `wpscanteam/wpscan` | WordPress black-box scanner |
| joomscan / CMSmap | `OWASP/joomscan`, `Dionach/CMSmap` | CMS-specific |
| retire.js | `RetireJS/retire.js` | Flag vulnerable JS libs (this repo ships a lite clone) |
| cvemap | `projectdiscovery/cvemap` | CLI over CVE data |
| nomore403 | `devploit/nomore403` | 403/40X bypass automation |

## 12 · Per-class exploitation
| Class | Tools |
|---|---|
| **XSS** | ⭐ `hahwul/dalfox` · `s0md3v/XSStrike` · `ssl/ezXSS` (blind) · `mandatoryprogrammer/xsshunter` · `LewisArdern/bXSS` · `fcavallarin/domdig` (DOM/SPA) |
| **SQLi** | ⭐ `sqlmapproject/sqlmap` · ⭐ `r0oth3x49/ghauri` · `Charlie-belmer/nosqli` · `codingo/NoSQLMap` |
| **SSRF** | ⭐ `swisskyrepo/SSRFmap` · `tarunkant/Gopherus` (gopher→RCE) · `assetnote/surf` (cloud SSRF filter) · `teknogeek/ssrf-sheriff` · DNS-rebind: `nccgroup/singularity` |
| **SSTI** | `vladko312/SSTImap` · `epinna/tplmap` |
| **XXE** | `enjoiz/XXEinjector` · `luisfontes19/xxexploiter` · `BuffaloWill/oxml_xxe` · `GoSecure/dtd-finder` |
| **Cmd injection** | `commixproject/commix` |
| **CORS** | `s0md3v/Corsy` · `Shivangx01b/CorsMe` |
| **CRLF** | `Nefcore/CRLFsuite` · `dwisiswant0/crlfuzz` |
| **Open redirect** | `r0075h3ll/Oralyzer` · `devanshbatham/OpenRedireX` |
| **Deserialization** | `frohoff/ysoserial` (Java) · `pwntester/ysoserial.net` · `ambionics/phpggc` (PHP) · `BishopFox/GadgetProbe` |
| **Request smuggling** | 🧩 `PortSwigger/http-request-smuggler` · `defparam/smuggler` · `BishopFox/h2csmuggler` |
| **Race condition** | 🧩 `PortSwigger/turbo-intruder` (single-packet) · `nccgroup/requests-racer` |
| **Cache poisoning** | `xhzeem/toxicache` · 🧩 param-miner |
| **IDOR/authZ** | 🧩 `Quitten/Autorize` (Burp — the standard) |
| **GraphQL** | 🧩 `doyensec/inql` · `nikitastupin/clairvoyance` (recover schema) · `dolevf/graphql-cop` · `swisskyrepo/GraphQLmap` |
| **Directory traversal** | `wireghoul/dotdotpwn` · 🧩 `bayotop/off-by-slash` (NGINX alias) |
| **postMessage** | 🧩 `fransr/postMessage-tracker` |
| **CSP bypass** | `renniepak/CSPBypass` · `zigoo0/JSONBee` |
| **Prototype pollution** | 🧩 DOM Invader (Burp) · `dwisiswant0/ppfuzz` · `kleiton0x00/ppmap` · `msrkp/PPScan` |
| **LFI / traversal + filter chains** | `hansmach1ne/LFImap` · `synacktiv/php_filter_chains_oob` · `wireghoul/dotdotpwn` |
| **Dependency confusion / supply chain** | `visma-prodsec/confused` · `praetorian-inc/gato` · `zizmorcore/zizmor` |
| **LLM / AI app testing** | `NVIDIA/garak` (LLM vuln scanner) · `Azure/PyRIT` · `promptfoo/promptfoo` · `protectai/rebuff` · `leondz/garak` · Burp AI / "AI prompt fuzzer" |

> **Testing an AI/LLM feature?** See [`Payloads/llm_ai.txt`](./Payloads/llm_ai.txt) for
> prompt-injection, insecure-output (AI→XSS), and agent/tool-abuse payloads. Garak and
> promptfoo automate jailbreak/injection probes; the real bounties are the *technical*
> impacts (XSS/SSRF/RCE via output or tools, cross-tenant data leak), not off-policy text.

## 13 · Cloud, buckets & origin-IP
| Tool | Repo | Notes |
|---|---|---|
| ⭐ S3Scanner | `sa7mon/S3Scanner` | Find + dump open S3 buckets |
| CloudScraper | `jordanpotti/CloudScraper` | Enumerate S3 / Azure Blob / DO Spaces |
| CloudBrute | `0xsha/CloudBrute` | Multi-cloud asset brute |
| s3dns | `olizimmermann/s3dns` | Passive bucket discovery via DNS |
| festin | `cr0hn/festin` | S3 weakness discovery |
| dufflebag | `BishopFox/dufflebag` | Search exposed EBS volumes for secrets |
| ⭐ hakoriginfinder | `hakluke/hakoriginfinder` | Find origin host behind a reverse proxy |
| CloudRip | `staxsum/CloudRip` | Origin IP behind Cloudflare |

## 14 · Subdomain takeover
| Tool | Repo | Notes |
|---|---|---|
| ⭐ dnsReaper | `punk-security/dnsReaper` | ~50 takeover signatures, fast |
| ⭐ subzy | `PentestPad/subzy` | Fingerprint-based takeover check |
| nuclei takeovers | `-t http/takeovers/` | Template set, folds into existing pipeline |
| can-i-take-over-xyz | `EdOverflow/can-i-take-over-xyz` | The reference: which services are claimable |
| subjack 💤 | `haccer/subjack` | Classic Go checker |

## 15 · Auth: JWT / OAuth / SSO
| Tool | Repo | Notes |
|---|---|---|
| ⭐ jwt_tool | `ticarpi/jwt_tool` | Test/tamper/crack JWTs (alg:none, key confusion, kid) |
| jwt-hack | `hahwul/jwt-hack` | JWT attack helper |
| 🧩 jwt-heartbreaker | `wallarm/jwt-heartbreaker` | Burp — detect known/public signing keys |
| c-jwt-cracker | `brendan-rius/c-jwt-cracker` | Brute weak HS256 secrets |
| hashcat `-m 16500` | — | GPU-crack JWT HMAC secrets |

## 16 · Proxies & interception
| Tool | Repo | Notes |
|---|---|---|
| ⭐ Burp Suite | portswigger.net | The manual-testing standard (Pro for scanner/extensions) |
| ⭐ Caido | caido.io | Fast modern Burp alternative, Rust |
| mitmproxy | `mitmproxy/mitmproxy` | Scriptable intercepting proxy |
| proxify | `projectdiscovery/proxify` | Capture/replay HTTP(S), MITM for pipelines |
| mitmproxy2swagger | `alufers/mitmproxy2swagger` | Build an OpenAPI spec from captured traffic |
| hetty | `dstotijn/hetty` | Open-source Burp-lite |
| **Essential Burp extensions** | — | Autorize · param-miner · turbo-intruder · HTTP Request Smuggler · inql · Backslash Powered Scanner · JS Link Finder · nowafpls |

## 17 · Monitoring & continuous recon
| Tool | Repo | Notes |
|---|---|---|
| ⭐ notify | `projectdiscovery/notify` | Alert pipelines to chat |
| jsmon | `robre/jsmon` | Watch JS files for new endpoints |
| Substr3am | `nexxai/Substr3am` | Watch new TLS certs for a target |
| gitGraber | `hisxo/gitGraber` | Watch GitHub for leaked keywords |
| reconFTW | `six2dez/reconftw` | Cron it for recurring full recon |

## 18 · Mobile & thick client
| Tool | Repo | Notes |
|---|---|---|
| ⭐ MobSF | `MobSF/Mobile-Security-Framework-MobSF` | Static+dynamic APK/IPA analysis |
| ⭐ frida | `frida/frida` | Runtime hooking (cert pinning bypass, etc.) |
| objection | `sensepost/objection` | Frida-powered runtime toolkit |
| jadx | `skylot/jadx` | Decompile APK → readable Java |
| apktool | `iBotPeaches/Apktool` | Unpack/repack APK resources |
| awesome-mobile-security | `vaib25vicky/awesome-mobile-security` | The reference list |

## 19 · Automation frameworks
| Tool | Repo | Notes |
|---|---|---|
| ⭐ reconftw | `six2dez/reconftw` | Full automated recon pipeline (opinionated, maintained) |
| Osmedeus | `j3ssie/Osmedeus` | Recon + scan workflow engine |
| nuclei + notify + anew | — | The DIY pipeline most pros actually run |
| Sn1per | `1N3/Sn1per` | All-in-one pentest framework |
| **`bounty_recon.py`** | *this repo* | Recon + scan + AI triage + visual report in one file |

## 20 · AI-assisted
| Tool | Repo | Notes |
|---|---|---|
| nuclei-ai / cvemap | ProjectDiscovery | AI template gen + CVE lookup |
| PentestGPT | `GreyDGL/PentestGPT` | LLM pentest assistant |
| `--ai-triage` | *this repo* | 3-phase triage (worth it? → reproduce → CVSS) on findings |
| **Note** | — | AI *proposes*, OOB *confirms*. Never submit an AI-asserted bug unverified. |

## 21 · Wordlists & payloads
| Resource | Repo | Notes |
|---|---|---|
| ⭐ SecLists | `danielmiessler/SecLists` | The wordlist monorepo (Discovery, fuzzing, creds) |
| ⭐ PayloadsAllTheThings | `swisskyrepo/PayloadsAllTheThings` | Payloads + bypasses per class |
| assetnote wordlists | wordlists.assetnote.io | Huge, data-driven content/param lists |
| fuzzdb | `fuzzdb-project/fuzzdb` | Attack patterns + resource discovery |
| OneListForAll | `six2dez/OneListForAll` | Merged resolver/content wordlist |
| this repo `Payloads/` | *this repo* | Curated per-class starter payloads |

---

## 🚀 One-shot install

### Go stack (ProjectDiscovery + tomnomnom + friends)
```bash
# ProjectDiscovery core
for t in subfinder/v2/cmd/subfinder httpx/cmd/httpx nuclei/v3/cmd/nuclei \
         naabu/v2/cmd/naabu katana/cmd/katana dnsx/cmd/dnsx tlsx/cmd/tlsx \
         interactsh/cmd/interactsh-client notify/cmd/notify \
         asnmap/cmd/asnmap mapcidr/cmd/mapcidr uncover/cmd/uncover \
         alterx/cmd/alterx cvemap/cmd/cvemap urlfinder/cmd/urlfinder; do
  go install -v "github.com/projectdiscovery/${t}@latest"
done

# tomnomnom glue
for t in anew gf qsreplace unfurl assetfinder waybackurls; do
  go install -v "github.com/tomnomnom/${t}@latest"
done

# fuzz / crawl / xss / urls / takeover
go install -v github.com/ffuf/ffuf/v2@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/hahwul/dalfox/v2@latest
go install -v github.com/jaeles-project/gospider@latest
go install -v github.com/hakluke/hakrawler@latest
go install -v github.com/d3mondev/puredns/v2@latest
go install -v github.com/PentestPad/subzy@latest
go install -v github.com/ticarpi/jwt_tool@latest   # (pipx also works)

# gf pattern packs
mkdir -p ~/.gf && git clone https://github.com/1ndianl33t/Gf-Patterns ~/.gf-tmp \
  && cp ~/.gf-tmp/*.json ~/.gf/ && rm -rf ~/.gf-tmp
```

### pipx / pip tools
```bash
pipx install arjun && pipx install uro && pipx install git+https://github.com/xnl-h4ck3r/waymore.git
pipx install dirsearch
pip install sqlmap-cli 2>/dev/null || pipx install git+https://github.com/sqlmapproject/sqlmap.git
```

### Rust / brew
```bash
brew install trufflehog gitleaks ffuf rustscan feroxbuster gowitness amass || true
cargo install --git https://github.com/sa7mon/S3Scanner 2>/dev/null || true
```

### Wordlists
```bash
git clone --depth 1 https://github.com/danielmiessler/SecLists ~/wordlists/SecLists
git clone --depth 1 https://github.com/swisskyrepo/PayloadsAllTheThings ~/wordlists/PayloadsAllTheThings
```

### Then: feed it all into this repo's scanner
```bash
python3 bounty_recon.py -t target.com --profile safe --ai-triage --html --out-dir ./reports
```


---

## 📚 Appendix · Full merge from the community awesome-lists

Everything from four of the most-referenced community collections, folded in,
de-duplicated against the curated catalog above, and re-grouped by phase. Entries
here are the **long tail** — many are niche, single-purpose, or lightly maintained
(verify the repo's recent commits before relying on one). Anything already covered
above is intentionally omitted to avoid duplication.

**Sources merged:**
- [`vavkamil/awesome-bugbounty-tools`](https://github.com/vavkamil/awesome-bugbounty-tools)
- [`0xKayala/BugBountyTools`](https://github.com/0xKayala/BugBountyTools)
- [`nahamsec/Resources-for-Beginner-Bug-Bounty-Hunters`](https://github.com/nahamsec/Resources-for-Beginner-Bug-Bounty-Hunters) (`assets/tools.md`)
- [`0xmaximus/Galaxy-Bugbounty-Checklist`](https://github.com/0xmaximus/Galaxy-Bugbounty-Checklist) — a checklist/payload repo (no standalone tool list); folded into [`Checklist/`](./Checklist) and [`Payloads/`](./Payloads) as reference.

> 🧰 **Our own tool in this stack:** [`bounty_recon.py`](./bounty_recon.py) — the
> single-file recon + scan + AI-triage + visual-report pipeline this repo is built
> around (see [§19 Automation frameworks](#19--automation-frameworks)). The lists
> above are the raw inventory; `bounty_recon.py` is what chains a useful slice of
> them into one `--profile safe` run.

### Subdomain enumeration & DNS

| Tool | Repo / link | What it does |
|---|---|---|
| altdns | `infosec-au/altdns` | Generates permutations, alterations and mutations of subdomains and then resolves them |
| autoSubTakeover | `jordyzomer/autosubtakeover` | A tool used to check if a CNAME resolves to the scope address. If the CNAME resolves to a non-scope address it might be worth checking out if subdomain takeo... |
| brutesubs | `anshumanbh/brutesubs` | An automation framework for running multiple open sourced subdomain bruteforcing tools (in parallel) using your own wordlists via Docker Compose |
| bugcrowd-levelup-subdomain-enumeration | `appsecco/bugcrowd-levelup-subdomain-enumeration` | This repository contains all the material from the talk "Esoteric sub-domain enumeration techniques" given at Bugcrowd LevelUp 2017 virtual conference |
| BuiltWith | [link](https://builtwith.com) | A very handy Browser Extension (for Chrome, Firefox) that checks for more than 18,000 types of internet technologies. Gives you a very quick glance on what a... |
| censys-enumeration | `0xbharath/censys-enumeration` | A script to extract subdomains/emails for a given domain using SSL/TLS certificate dataset on Censys |
| censys-subdomain-finder | `christophetd/censys-subdomain-finder` | Perform subdomain enumeration using the certificate transparency logs from Censys. |
| cnames | `cybercdh/cnames` | take a list of resolved subdomains and output any corresponding CNAMES en masse. |
| crt.go | `taurusomar/crt.sh` | This Go script simplifies the process of efficiently saving and analyzing subdomain output from the crt.sh website. |
| crtndstry | `nahamsec/crtndstry` | Yet another subdomain finder |
| dns-parallel-prober | `lorenzog/dns-parallel-prober` | his is a parallelised domain name prober to find as many subdomains of a given domain as fast as possible. |
| dnscan | `rbsec/dnscan` | dnscan is a python wordlist-based DNS subdomain scanner. |
| domain | `jhaddix/domain` | enumall.py Setup script for Regon-ng |
| domained | `typeerror/domained` | Multi Tool Subdomain Enumeration |
| goaltdns | `subfinder/goaltdns` | A permutation generation tool written in golang. |
| hakip2host | `hakluke/hakip2host` | hakip2host takes a list of IP addresses via stdin, then does a series of checks to return associated domain names. |
| haktrails | `hakluke/haktrails` | Golang client for querying SecurityTrails API data |
| HostileSubBruteforcer | `nahamsec/hostilesubbruteforcer` | This app will bruteforce for existing subdomains and provide information if the 3rd party host has been properly setup. |
| NSBrute | `shivsahni/nsbrute` | Python utility to takeover domains vulnerable to AWS NS Takeover |
| related-domains | `gwen001/related-domains` | Find related domains of a given domain. this tool search for domains that have been registered by the same peoples/companies. |
| scilla | `edoardottt/scilla` | Information Gathering tool - DNS / Subdomains / Ports / Directories enumeration |
| second-order | `mhmdiaa/second-order` | Second-order subdomain takeover scanner |
| sub3suite | `3nock/sub3suite` | A research-grade suite of tools for subdomain enumeration, intelligence gathering and attack surface mapping. |
| subHijack | `vavkamil/old-repos-backup` | Hijacking forgotten & misconfigured subdomains |
| SubOver | `ice3man543/subover` | A Powerful Subdomain Takeover Tool |
| Subra | `si9int/subra` | A Web-UI for subdomain enumeration (subfinder) |
| Sudomy | `screetsec/sudomy` | Sudomy is a subdomain enumeration tool to collect subdomains and analyzing domains performing automated reconnaissance (recon) for bug hunting / pentesting |
| takeover | `mzfr/takeover` | A tool for testing subdomain takeover possibilities at a mass scale. |
| tko-subs | `anshumanbh/tko-subs` | A tool that can help detect and takeover subdomains with dead DNS records |
| tugarecon | `lordneostark/tugarecon` | Fast subdomains enumeration tool for penetration testers. |
| Turbolist3r | `fleetcaptain/turbolist3r` | Subdomain enumeration tool with analysis features for discovered domains |
| VHostScan | `codingo/vhostscan` | A virtual host scanner that performs reverse lookups |

### Port scanning & network

| Tool | Repo / link | What it does |
|---|---|---|
| NetFuzzer | `0xkayala/netfuzzer` | NetFuzzer is a comprehensive network security assessment tool |
| NimScan | `elddy/nimscan` | Fast Port Scanner 🚀 |
| nrich | [link](https://gitlab.com/shodan-public/nrich) | A command-line tool to quickly analyze all IPs in a file and see which ones have open ports/ vulnerabilities. |
| sandmap | `trimstray/sandmap` | Nmap on steroids. Simple CLI with the ability to run pure Nmap engine, 31 modules with 459 scan profiles. |
| ScanCannon | `johnnyxmas/scancannon` | Combines the speed of masscan with the reliability and detailed enumeration of nmap |
| Shodan | [link](https://www.shodan.io/) | Internet-wide network reconnaissance |
| Wireshark | [link](https://www.wireshark.org) | Wireshark is a network protocol analyzer that lets you capture and read network packets. |
| Zmap | `zmap/zmap` | Large-scale network scanner |

### Screenshots & visual

| Tool | Repo / link | What it does |
|---|---|---|
| httpscreenshot | `breenmachine/httpscreenshot` | HTTPScreenshot is a tool for grabbing screenshots and HTML of large numbers of websites. |
| invisible-playwright | `feder-cr/invisible_playwright` | Playwright wrapper for a stealth-patched Firefox 150 binary, useful for screenshotting and recon against targets with anti-bot detection (reCAPTCHA v3, Finge... |
| screenshoteer | `vladocar/screenshoteer` | Make website screenshots and mobile emulations from the command line. |
| scrying | `nccgroup/scrying` | A tool for collecting RDP, web and VNC screenshots all in one place |
| WitnessMe | `byt3bl33d3r/witnessme` | Web Inventory tool, takes screenshots of webpages using Pyppeteer (headless Chrome/Chromium) and provides some extra bells & whistles to make life easier. |

### Tech fingerprint

| Tool | Repo / link | What it does |
|---|---|---|
| python-builtwith | `claymation/python-builtwith` | BuiltWith API client |

### Content & link discovery

| Tool | Repo / link | What it does |
|---|---|---|
| AutoRecon | `tib3rius/autorecon` | AutoRecon is a multi-threaded network reconnaissance tool which performs automated enumeration of services. It is intended as a time-saving tool for use in C... |
| BurpJSLinkFinder | `initroot/burpjslinkfinder` | Burp Extension for a passive scanning JS files for endpoint links. |
| Censys | [link](https://censys.io) | Censys is a public search engine that enables researchers to quickly ask questions about the hosts and networks that compose the Internet. |
| crawley | `s0rg/crawley` | fast, feature-rich unix-way web scraper/crawler written in Golang. |
| crt.sh | [link](https://crt.sh) | SSL certificate search tool |
| Crunchbase | [link](https://www.crunchbase.com/) | For finding Information about Businesses and their acquisitions |
| dirbuster-ng | `digination/dirbuster-ng` | dirbuster-ng is C CLI implementation of the Java dirbuster tool |
| dirsearch | `evilsocket/dirsearch` | A Go implementation of dirsearch. |
| dirstalk | `stefanoj3/dirstalk` | Modern alternative to dirbuster/dirb |
| filebuster | `henshin/filebuster` | An extremely fast and flexible web fuzzer |
| Gauplus | `bp0lr/gauplus` | Fetch URLs from various sources |
| github-endpoints | `gwen001/github-endpoints` | This Go tool performs searches on GitHub and parses the results to find endpoints of a given domain. |
| GoLinkFinder | `0xsha/golinkfinder` | A fast and minimal JS endpoint extractor |
| hunter.io | [link](https://www.hunter.io) | Email Enumeration for big corps |
| intelx.io | [link](https://intelx.io/) | Swiss army Knife of OSINT |
| JS-Scan | `zseano/js-scan` | a .js scanner, built in php. designed to scrape urls and other info |
| jsfinder | `kacakb/jsfinder` | A tool that scans web pages to find JavaScript file URLs linked in the HTML source code. |
| jsleak | `byt3hx/jsleak` | jsleak is a tool to find secret , paths or links in JavaScript files or source code. |
| LinksDumper | `arbazkiraak/linksdumper` | Extract (links/possible endpoints) from responses & filter them via decoding/sorting |
| linx | `riza/linx` | Reveals invisible links within JavaScript files |
| meg | `tomnomnom/meg` | meg is a tool for fetching lots of URLs but still being 'nice' to servers. It can be used to fetch many paths for many hosts; fetching one path for all hosts... |
| NerdyData | [link](https://nerdydata.com/) | Search Engine for Source Code |
| recursebuster | `c-sto/recursebuster` | rapid content discovery tool for recursively querying webservers, handy in pentesting and web application assessments |
| reNgine | `yogeshojha/rengine` | reNgine is a web application reconnaissance suite with a focus on a highly configurable streamlined recon process. |
| Searchcode | [link](https://searchcode.com/) | Helping you find real world examples of functions, API's and libraries over 90 languages across multiple sources |
| Spiderfoot | `smicallef/spiderfoot` | An open source intelligence (OSINT) automation tool. It integrates with just about every data source available and utilises a range of methods for data analy... |
| urlgrab | `iamstoxe/urlgrab` | A golang utility to spider through a website searching for additional links. |
| vaf | `andreiverse/vaf` | Vaf is a cross-platform very advanced and fast web fuzzer written in nim . |
| Virus Total | [link](https://www.virustotal.com) | WHOIS, DNS, and subdomain recon |
| ZoomEye | [link](https://www.zoomeye.org/) | Search engine for specific network components |

### Parameters & fuzzing

| Tool | Repo / link | What it does |
|---|---|---|
| fuzz.txt | `bo0om/fuzz.txt` | Potentially dangerous files |
| fuzzapi | `fuzzapi/fuzzapi` | Fuzzapi is a tool used for REST API pentesting and uses API_Fuzzer gem |
| fuzzilli | `googleprojectzero/fuzzilli` | A JavaScript Engine Fuzzer |
| IntruderPayloads | `1n3/intruderpayloads` | A collection of Burpsuite Intruder payloads, BurpBounty payloads, fuzz lists, malicious file uploads and web pentesting methodologies and checklists. |
| parameth | `mak-/parameth` | This tool can be used to brute discover GET and POST parameters |
| ParamPamPam | `bo0om/parampampam` | This tool for brute discover GET and POST parameters. |
| vaf | `d4rckh/vaf` | very advanced (web) fuzzer written in Nim. |

### Monitoring

| Tool | Repo / link | What it does |
|---|---|---|
| Axiom | `pry0cc/axiom` | Project Axiom is a set of utilities for managing a small dynamic infrastructure setup for bug bounty and pentesting. |
| Joplin | [link](https://joplinapp.org/) | Joplin is a free, open source note taking and to-do application, which can handle a large number of notes organised into notebooks. The notes are searchable,... |
| Notion | [link](https://notion.so) | Write, plan, collaborate, and get organized — all in one tool. |
| PenTest.ws | [link](https://pentest.ws/features) | PenTest.WS is a penetration testing web application for organizing hosts, services, vulnerabilities and credentials during a penetration test. A reporting mo... |
| Reconness | `reconness/reconness` | ReconNess helps you to run and keep all your #recon in the same place allowing you to focus only on the potentially vulnerable targets without distraction an... |
| Updog | `sc0tfree/updog` | Updog is a replacement for Python's SimpleHTTPServer. It allows uploading and downloading via HTTP/S, can set ad hoc SSL certificates and use HTTP basic auth. |
| Xmind | [link](https://www.xmind.net/) | XMind, a full-featured mind mapping and brainstorming tool, designed to generate ideas, inspire creativity, brings productivity in a remote WFH team. |

### Command / CRLF / header injection

| Tool | Repo / link | What it does |
|---|---|---|
| CRLF-Injection-Scanner | `michaelstott/crlf-injection-scanner` | Command line tool for testing CRLF injection on a list of domains. |
| headi | `mlcsec/headi` | Customisable and automated HTTP header injection. |
| Injectus | `bountystrike/injectus` | CRLF and open redirect fuzzer |

### CORS / CSRF

| Tool | Repo / link | What it does |
|---|---|---|
| cors-scanner | `laconicwolf/cors-scanner` | A multi-threaded scanner that helps identify CORS flaws/misconfigurations |
| Corser | `cyinnove/corser` | Corser is a Golang CLI Application for Advanced CORS Misconfiguration Detection. |
| CORStest | `rub-nds/corstest` | A simple CORS misconfiguration scanner |
| XSRFProbe | `0xinfection/xsrfprobe` | The Prime Cross Site Request Forgery (CSRF) Audit and Exploitation Toolkit. |

### Directory traversal & file inclusion

| Tool | Repo / link | What it does |
|---|---|---|
| Burp-LFI-tests | `team-firebugs/burp-lfi-tests` | Fuzzing for LFI using Burpsuite |
| FDsploit | `chrispetrou/fdsploit` | File Inclusion & Directory Traversal fuzzing, enumeration & exploitation tool. |
| LFI-Enum | `mthbernardes/lfi-enum` | Scripts to execute enumeration via LFI |
| LFI-files | `hussein98d/lfi-files` | Wordlist to bruteforce for LFI |
| LFISuite | `d35m0nd142/lfisuite` | Totally Automatic LFI Exploiter (+ Reverse Shell) and Scanner |
| liffier | `momenbasel/liffier` | tired of manually add dot-dot-slash to your possible path traversal? this short snippet will increment ../ on the URL. |
| liffy | `mzfr/liffy` | Local file inclusion exploitation tool |

### GraphQL

| Tool | Repo / link | What it does |
|---|---|---|
| graphql_beautifier | `zidekmat/graphql_beautifier` | Burp Suite extension to help make Graphql request more readable |
| shapeshifter | `szski/shapeshifter` | GraphQL security testing tool |

### Open redirect

| Tool | Repo / link | What it does |
|---|---|---|
| dom-red | `naategh/dom-red` | Small script to check a list of domains against open redirect vulnerability |

### Race condition

| Tool | Repo / link | What it does |
|---|---|---|
| race-the-web | `thehackerdev/race-the-web` | Tests for race conditions in web applications. Includes a RESTful API to integrate into a continuous integration pipeline. |
| racepwn | `racepwn/racepwn` | Race Condition framework |
| razzer | `compsec-snu/razzer` | A Kernel fuzzer focusing on race bugs |

### Request smuggling

| Tool | Repo / link | What it does |
|---|---|---|
| http-request-smuggling | `anshumanpattnaik/http-request-smuggling` | HTTP Request Smuggling Detection Tool |
| tiscripts | `defparam/tiscripts` | These scripts I use to create Request Smuggling Desync payloads for CLTE and TECL style attacks. |

### SSRF

| Tool | Repo / link | What it does |
|---|---|---|
| B-XSSRF | `spidermate/b-xssrf` | Toolkit to detect and keep track on Blind XSS, XXE & SSRF |
| dns-rebind-toolkit | `brannondorsey/dns-rebind-toolkit` | A front-end JavaScript toolkit for creating DNS rebinding attacks. |
| dnsFookup | `makuga01/dnsfookup` | DNS rebinding toolkit |
| dref | `fsecurelabs/dref` | DNS Rebinding Exploitation Framework |
| extended-ssrf-search | `damian89/extended-ssrf-search` | Smart ssrf scanner using different methods like parameter brute forcing in post and get... |
| gaussrf | `kathanp19/gaussrf` | Fetch known URLs from AlienVault's Open Threat Exchange, the Wayback Machine, and Common Crawl and Filter Urls With OpenRedirection or SSRF Parameters. |
| grafana-ssrf | `randomrobbiebf/grafana-ssrf` | Authenticated SSRF in Grafana |
| ground-control | `jobertabma/ground-control` | A collection of scripts that run on my web server. Mainly for debugging SSRF, blind XSS, and XXE vulnerabilities. |
| httprebind | `daeken/httprebind` | Automatic tool for DNS rebinding-based SSRF attacks |
| lorsrf | `knassar702/lorsrf` | Bruteforcing on Hidden parameters to find SSRF vulnerability using GET and POST Methods |
| rbndr | `taviso/rbndr` | Simple DNS Rebinding Service |
| sentrySSRF | `xawdxawdx/sentryssrf` | Tool to searching sentry config on page or in javascript files and check blind SSRF |
| ssrfDetector | `jacobreynolds/ssrfdetector` | Server-side request forgery detector |
| SSRFire | `micha3lb3n/ssrfire` | An automated SSRF finder. Just give the domain name and your server and chill! ;) Also has options to find XSS and open redirects |
| whonow | `brannondorsey/whonow` | A "malicious" DNS server for executing DNS Rebinding attacks on the fly (public instance running on rebind.network:53) |

### SQL injection

| Tool | Repo / link | What it does |
|---|---|---|
| andor | `sadicann/andor` | Blind SQL Injection Tool with Golang |
| Blinder | `mhaskar/blinder` | A python library to automate time-based blind SQL injection |
| BurpSQLTruncSanner | `initroot/burpsqltruncsanner` | Messy BurpSuite plugin for SQL Truncation vulnerabilities. |
| ESC | `netspi/esc` | Evil SQL Client (ESC) is an interactive .NET SQL console client with enhanced SQL Server discovery, access, and data exfiltration features. |
| mssqli-duet | `keramas/mssqli-duet` | SQL injection script for MSSQL that extracts domain users from an Active Directory environment based on RID bruteforcing |
| mssqlproxy | `blackarrowsec/mssqlproxy` | mssqlproxy is a toolkit aimed to perform lateral movement in restricted environments through a compromised Microsoft SQL Server via socket reuse |
| sqli-hunter | `zt2/sqli-hunter` | SQLi-Hunter is a simple HTTP / HTTPS proxy server and a SQLMAP API wrapper that makes digging SQLi easy. |
| SQLiScanner | `0xbug/sqliscanner` | Automatic SQL injection with Charles and sqlmap api |
| sqliv | `the-robot/sqliv` | massive SQL injection vulnerability scanner |
| waybackSqliScanner | `ghostlulzhacks/waybacksqliscanner` | Gather urls from wayback machine then test each GET parameter for sql injection. |

### XSS

| Tool | Repo / link | What it does |
|---|---|---|
| BitBlinder | `bitthebyte/bitblinder` | BurpSuite extension to inject custom cross-site scripting payloads on every form/request submitted to detect blind XSS vulnerabilities |
| BruteXSS | `rajeshmajumdar/brutexss` | BruteXSS is a tool written in python simply to find XSS vulnerabilities in web application. |
| docem | `whitel1st/docem` | Uility to embed XXE and XSS payloads in docx,odt,pptx,etc (OXML_XEE on steroids) |
| dom-based-xss-finder | `asaiken/dom-based-xss-finder` | Chrome extension that finds DOM based XSS vulnerabilities |
| domxssscanner | `yaph/domxssscanner` | DOMXSS Scanner is an online tool to scan source code for DOM based XSS vulnerabilities |
| extended-xss-search | `damian89/extended-xss-search` | A better version of my xssfinder tool - scans for different types of xss on a list of urls. |
| femida | `wish-i-was/femida` | Automated blind-xss search for Burp Suite |
| findom-xss | `dwisiswant0/findom-xss` | A fast DOM based XSS vulnerability scanner with simplicity. |
| JSShell | `den1al/jsshell` | An interactive multi-user web JS shell |
| rexsser | `profmoriarity/rexsser` | This is a burp plugin that extracts keywords from response using regexes and test for reflected XSS on the target scope. |
| shadow-workers | `shadow-workers/shadow-workers` | Shadow Workers is a free and open source C2 and proxy designed for penetration testers to help in the exploitation of XSS and malicious Service Workers (SW) |
| sleepy-puppy | `netflix-skunkworks/sleepy-puppy` | Sleepy Puppy XSS Payload Management Framework |
| tracy | `nccgroup/tracy` | A tool designed to assist with finding all sinks and sources of a web application and display these results in a digestible manner. |
| vaya-ciego-nen | `hipotermia/vaya-ciego-nen` | Detect, manage and exploit Blind Cross-site scripting (XSS) vulnerabilities. |
| weaponised-XSS-payloads | `hakluke/weaponised-xss-payloads` | XSS payloads designed to turn alert(1) into P1 |
| XSpear | `hahwul/xspear` | Powerful XSS Scanning and Parameter analysis tool&gem |
| XSS-Radar | `bugbountyforum/xss-radar` | XSS Radar is a tool that detects parameters and fuzzes them for cross-site scripting vulnerabilities. |
| Xss-Sql-Fuzz | `jiangsir404/xss-sql-fuzz` | burpsuite 插件对GP所有参数(过滤特殊参数)一键自动添加xss sql payload 进行fuzz |
| xss2png | `vavkamil/xss2png` | PNG IDAT chunks XSS payload generator |
| XSSCon | `menkrep1337/xsscon` | XSSCon: Simple XSS Scanner tool |
| xsscrapy | `danmcinerney/xsscrapy` | XSS spider - 66/66 wavsep XSS detected |
| xsser | `epsylon/xsser` | Cross Site "Scripter" (aka XSSer) is an automatic -framework- to detect, exploit and report XSS vulnerabilities in web-based applications. |
| xsshunter_client | `mandatoryprogrammer/xsshunter_client` | Correlated injection proxy tool for XSS Hunter |
| xssmap | `jewel591/xssmap` | XSSMap 是一款基于 Python3 开发用于检测 XSS 漏洞的工具 |
| XSSOauthPersistence | `dxa4481/xssoauthpersistence` | Maintaining account persistence via XSS and Oauth |
| xssor2 | `evilcos/xssor2` | XSS'OR - Hack with JavaScript. |
| xssValidator | `nvisium/xssvalidator` | This is a burp intruder extender that is designed for automation and validation of XSS vulnerabilities. |
| XSSwagger | `vavkamil/xsswagger` | A simple Swagger-ui scanner that can detect old versions vulnerable to various XSS attacks |

### XXE

| Tool | Repo / link | What it does |
|---|---|---|
| metahttp | `vp777/metahttp` | A bash script that automates the scanning of a target network for HTTP resources through XXE |
| xxeserv | `staaldraad/xxeserv` | A mini webserver with FTP support for XXE payloads |

### Cache poisoning & WAF evasion

| Tool | Repo / link | What it does |
|---|---|---|
| Forbidden Buster | `sn1r/forbidden-buster` | A tool designed to automate various techniques in order to bypass HTTP 401 and 403 response codes and gain access to unauthorized areas in the system. |
| nowafpls | `assetnote/nowafpls` | Burp Plugin to Bypass WAFs through the insertion of Junk Data. |
| XFFenum | `vavkamil/xffenum` | A simple tool to bypass 403 forbidden end-points behind load balancers (Cloudflare) based on X-Forwarded-For header. |

### Secrets / git exposure

| Tool | Repo / link | What it does |
|---|---|---|
| BruteX | `1n3/brutex` | Automatically brute force all services running on a target. |
| changeme | `ztgrace/changeme` | A default credential scanner. |
| DefaultCreds-cheat-sheet | `ihebski/defaultcreds-cheat-sheet` | One place for all the default credentials to assist the Blue/Red teamers activities on finding devices with default password |
| detect-secrets | `yelp/detect-secrets` | An enterprise friendly way of detecting and preventing secrets in code. |
| dvcs-ripper | `kost/dvcs-ripper` | Rip web accessible (distributed) version control systems: SVN/GIT/HG... |
| earlybird | `americanexpress/earlybird` | EarlyBird is a sensitive data detection tool capable of scanning source code repositories for clear text password violations, PII, outdated cryptography meth... |
| git-all-secrets | `anshumanbh/git-all-secrets` | A tool to capture all the git secrets by leveraging multiple open source git searching tools |
| git-secrets | `awslabs/git-secrets` | Prevents you from committing secrets and credentials into git repositories |
| git-vuln-finder | `cve-search/git-vuln-finder` | Finding potential software vulnerabilities from git commit messages |
| GitGot | `bishopfox/gitgot` | Semi-automated, feedback-driven tool to rapidly search through troves of public data on GitHub for sensitive secrets. |
| github-search | `gwen001/github-search` | Tools to perform basic search on GitHub. |
| GitHunter | `digininja/githunter` | A tool for searching a Git repository for interesting content |
| gitjacker | `liamg/gitjacker` | Leak git repositories from misconfigured websites |
| GitMiner | `unkl4b/gitminer` | Tool for advanced mining for content on Github |
| gitrob | `michenriksen/gitrob` | Reconnaissance tool for GitHub organizations |
| js-snitch | `vavkamil/js-snitch` | Scans remote JavaScript files with Trufflehog + Semgrep to detect leaked secrets. |
| keyFinder | `momenbasel/keyfinder` | A Chrome extension that passively scans web pages for API keys, tokens, and secrets using 80+ regex patterns and Shannon entropy analysis across 10 attack su... |
| patator | `lanjelot/patator` | Patator is a multi-purpose brute-forcer, with a modular design and a flexible usage. |
| rusty-hog | `newrelic/rusty-hog` | A suite of secret scanners built in Rust for performance. Based on TruffleHog |
| secret-bridge | `duo-labs/secret-bridge` | Monitors Github for leaked secrets |
| shhgit | `eth0izzle/shhgit` | Ah shhgit! Find GitHub secrets in real time |
| talisman | `thoughtworks/talisman` | By hooking into the pre-push hook provided by Git, Talisman validates the outgoing changeset for things that look suspicious - such as authorization tokens a... |
| thc-hydra | `vanhauser-thc/thc-hydra` | Hydra is a parallelized login cracker which supports numerous protocols to attack. |
| Trufflehog-Chrome-Extension | `trufflesecurity/trufflehog-chrome-extension` | Trufflehog-Chrome-Extension |
| whispers | `skyscanner/whispers` | Identify hardcoded secrets and dangerous behaviours |
| yar | `nielsing/yar` | Yar is a tool for plunderin' organizations, users and/or repositories. |

### Cloud & buckets

| Tool | Repo / link | What it does |
|---|---|---|
| 2tearsinabucket | `revenant40/2tearsinabucket` | Enumerate s3 buckets for a specific target. |
| AWSBucketDump | `jordanpotti/awsbucketdump` | Security Tool to Look For Interesting Files in S3 Buckets |
| Burp-AnonymousCloud | `codewatchorg/burp-anonymouscloud` | Burp extension that performs a passive scan to identify cloud buckets and then test them for publicly accessible vulnerabilities |
| CloudMapper | `duo-labs/cloudmapper` | Visualize cloud assets and permissions |
| dirlstr | `cybercdh/dirlstr` | Finds Directory Listings or open S3 buckets from a list of URLs |
| kicks3 | `abuvanth/kicks3` | S3 bucket finder from html,js and bucket misconfiguration testing tool |
| mass-s3-bucket-tester | `random-robbie/mass-s3-bucket-tester` | This tests a list of s3 buckets to see if they have dir listings enabled or if they are uploadable |
| Pacu | `rhinosecuritylabs/pacu` | AWS penetration testing toolkit |
| s3_objects_check | `nccgroup/s3_objects_check` | Whitebox evaluation of effective S3 object permissions, to identify publicly accessible files. |
| S3BucketList | `alecblance/s3bucketlist` | Firefox plugin that lists Amazon S3 Buckets found in requests |
| s3cario | `0xspade/s3cario` | This tool will get the CNAME first if it's a valid Amazon s3 bucket and if it's not, it will try to check if the domain is a bucket name. |
| S3Cruze | `jr0ch17/s3cruze` | All-in-one AWS S3 bucket tool for pentesters. |
| s3reverse | `hahwul/s3reverse` | The format of various s3 buckets is convert in one format. for bugbounty and security testing. |
| s3tk | `ankane/s3tk` | A security toolkit for Amazon S3 |
| s3viewer | `sharonbrizinov/s3viewer` | Publicly Open Amazon AWS S3 Bucket Viewer |
| ScoutSuite | `nccgroup/scoutsuite` | Multi-cloud security auditing tool |

### CMS

| Tool | Repo / link | What it does |
|---|---|---|
| aemhacker | `0ang3el/aem-hacker` | Tools to identify vulnerable Adobe Experience Manager (AEM) webapps. |
| aemscan | `raz0r/aemscan` | Adobe Experience Manager Vulnerability Scanner |
| pyfiscan | `fgeek/pyfiscan` | Free web-application vulnerability and version scanner |
| Temodar Agent | `xeloxa/temodar-agent` | AI-powered WordPress plugin/theme security analysis platform with Semgrep-based static analysis and agent-assisted investigation workflows |
| wprecon | `blackcrw/wprecon` | Wordpress Recon |
| WPSpider | `cyc10n3/wpspider` | A centralized dashboard for running and scheduling WordPress scans powered by wpscan utility. |

### JWT

| Tool | Repo / link | What it does |
|---|---|---|
| jwt-cracker | `lmammino/jwt-cracker` | Simple HS256 JWT token brute force cracker |
| jwt-key-id-injector | `dariusztytko/jwt-key-id-injector` | Simple python script to check against hypothetical JWT vulnerability. |
| jwtear | `kingsabri/jwtear` | Modular command-line tool to parse, create and manipulate JWT tokens for hackers |

### postMessage

| Tool | Repo / link | What it does |
|---|---|---|
| PostMessage_Fuzz_Tool | `kiranreddyrebel/postmessage_fuzz_tool` | #BugBounty #BugBounty Tools #WebDeveloper Tool |

### Vulnerability scanners

| Tool | Repo / link | What it does |
|---|---|---|
| arachni | `arachni/arachni` | Web Application Security Scanner Framework |
| BlackWidow | `1n3/blackwidow` | A Python based web application scanner to gather OSINT and fuzz for OWASP vulnerabilities on a target website. |
| Crossfyre Toolchain | `clickswave/crossfyre-toolchain` | Rust engines for subdomains, ports, content discovery, fingerprinting and nuclei-compatible templates, with each finding confirmed before it is reported. |
| Eagle | `bitthebyte/eagle` | Multithreaded Plugin based vulnerability scanner for mass detection of web-based applications vulnerabilities |
| Findsploit | `1n3/findsploit` | Find exploits in local and online databases instantly |
| flan | `cloudflare/flan` | A pretty sweet vulnerability scanner |
| getsploit | `vulnerscom/getsploit` | Command line utility for searching and downloading exploits |
| Lonkero | `bountyyfi/lonkero` | Enterprise-grade web vulnerability scanner with 60+ attack modules, built in Rust for penetration testing and security assessments. |
| metasploit-framework | `rapid7/metasploit-framework` | Metasploit Framework |
| Nessus | [link](https://www.tenable.com/products/nessus) | Commercial vulnerability scanner |
| Nmap command helper | [link](https://competent-goldberg-e5eefe.netlify.app/) | A tool that helps you with nmap commands. Has a build in training feature to help memorizing them. |
| NucleiFuzzer | `0xkayala/nucleifuzzer` | A Powerful Automation Tool for Web Vulnerability Scanning |
| OpenVAS | [link](https://www.openvas.org/) | Open-source vulnerability scanner |
| OWASP PTK | `denispodgurskii/pentestkit` | Browser-based vulnerability scanner for bug bounty and pentesting workflows, combining DAST, SAST, IAST, and SCA capabilities to detect runtime, source-level... |
| OWASP ZAP | `zaproxy/zaproxy` | World’s most popular free web security tools and is actively maintained by a dedicated international team of volunteers |
| Vigolium | `vigolium/vigolium` | High-fidelity vulnerability scanner fusing agentic AI with native speed, modularity, and precision |

### Web proxy & interception

| Tool | Repo / link | What it does |
|---|---|---|
| FoxyProxy Browser Extension | `foxyproxy/browser-extension` | FoxyProxy is an open-source, advanced proxy management tool that completely replaces Chrome's limited proxying capabilities. |

### API security

| Tool | Repo / link | What it does |
|---|---|---|
| Postman | [link](https://www.postman.com/) | API testing and security research |

### Mobile

| Tool | Repo / link | What it does |
|---|---|---|
| andriller | `den4uk/andriller` | Andriller - is software utility with a collection of forensic tools for smartphones. It performs read-only, forensically sound, non-destructive acquisition f... |
| Dex2Jar | `pxb1988/dex2jar` | Convert Android DEX files to JAR |
| Frida | [link](https://frida.re/) | Dynamic instrumentation toolkit for runtime manipulation |
| Ghidra | [link](https://ghidra-sre.org/) | A software reverse engineering (SRE) suite of tools developed by NSA's Research Directorate in support of the Cybersecurity mission |
| RMS - Runtime Mobile Security | `m0bilesecurity/rms-runtime-mobile-security` | Runtime Mobile Security (RMS) is a powerful web interface that helps you to manipulate Android Java Classes and Methods at Runtime |

### Exploitation frameworks

| Tool | Repo / link | What it does |
|---|---|---|
| RouterSploit | `threat9/routersploit` | Exploiting routers and IoT devices |
| sqlmap | [link](http://sqlmap.org/) | sqlmap is an open-source penetration testing tool that automates the process of detecting and exploiting SQL injection flaws and taking over of database serv... |
| Xsploit | `blackarch/blackarch` | Exploit automation |

### AI agents

| Tool | Repo / link | What it does |
|---|---|---|
| Agentic Bug Bounty Hunter | `awarexone/agentic-bug-hunter` | Claude Code plugin for autonomous bug bounty hunting across HackerOne, Bugcrowd, Intigriti and Immunefi — 15 skills, 33 commands and 9 agents covering recon-... |
| CybeDefend | `cybedefend/cybedefend` | Open source (AGPL-3.0) security audit run by your own coding agent: open source scanners first, then the agent hunts access control and business logic flaws... |
| Darkmoon | `ascit31/dark-moon` | Open source (GPL-3.0) autonomous AI penetration testing platform that orchestrates 80+ tools over MCP with dedicated per-technology offensive sub-agents (Gra... |
| Pentest-Swarm | `armur-ai/pentest-swarm-ai` | Open-source multi-agent AI pentester for web apps and APIs that confirms findings with out-of-band, differential-response and timing checks before reporting... |
| RedAmon | `samugit83/redamon` | Open source (MIT) self-hosted AI pentest framework that maps the target's attack surface into a graph, exploits from a Kali sandbox with human approval gates... |
| shannon | `keygraphhq/shannon` | Fully autonomous AI hacker to find actual exploits in your web apps. |

### Burp extensions

| Tool | Repo / link | What it does |
|---|---|---|
| AuthMatrix | [link](https://portswigger.net/bappstore/30d8ee9f40c041b0bfec67441aad158e) | AuthMatrix is an extension to Burp Suite that provides a simple way to test authorization in web applications and web services. With AuthMatrix, testers focu... |
| Autorize | [link](https://portswigger.net/bappstore/f9bbac8c4acf4aefa4d7dc92a991af2f) | Autorize is an extension aimed at helping the penetration tester to detect authorization vulnerabilities... |
| Burp Bounty | [link](https://portswigger.net/bappstore/618f0b2489564607825e93eeed8b9e0a) | Burp Bounty helps Burp Suite Professional users to quickly and easily build their own scan checks for use with Burp Scanner |
| Logger++ | [link](https://portswigger.net/bappstore/470b7057b86f41c396a97903377f3d81) | This extension can be used to log the requests and responses made by all Burp tools, and display them in a sortable table. It can also save the logged data i... |
| Param Miner | [link](https://portswigger.net/bappstore/17d2949a985c4b7ca092728dba871943) | Built to identify hidden, unlinked parameters, Param Miner is very useful when hunting for web cache poisoning vulnerabilities |

### Reporting & automation

| Tool | Repo / link | What it does |
|---|---|---|
| BountyIt | `bassammaged/bountyit` | Bug bounty automation |
| Bugcrowd Templates | `bugcrowd/vulnerability-rating-taxonomy` | Reporting templates |
| HackerOne Templates | `hacker0x01/hacker101` | Reporting guidelines |

### Useful / misc

| Tool | Repo / link | What it does |
|---|---|---|
| android-security-awesome | `ashishb/android-security-awesome` | A collection of android security related resources |
| ARS3NAL | `inflictx/arsenal` | Offline-first, searchable arsenal for pentest & bug bounty: ~1500 payloads, a click-to-build command generator, GTFOBins, wordlists, an embedded CyberChef, r... |
| AssetNote's Wordlists | [link](https://wordlists.assetnote.io/) | Collection of wordlists created by AssetNote. |
| awesome-vulnerable-apps | `vavkamil/awesome-vulnerable-apps` | Awesome Vulnerable Applications |
| bountyplz | `fransr/bountyplz` | Automated security reporting from markdown templates (HackerOne and Bugcrowd are currently the platforms supported) |
| Bypass bot detection | `portswigger/bypass-bot-detection` | Burp Suite extension that mutates ciphers to bypass TLS-fingerprint based bot detection. |
| canarytokens | [link](https://canarytokens.org/) | [Description](https://blog.thinkst.com/p/canarytokensorg-quick-free-detection.html) |
| ds_store_exp | `lijiejie/ds_store_exp` | A .DS_Store file disclosure exploit. It parses .DS_Store file and downloads files recursively. |
| Kxss | `emoe/kxss` | Detect cross-site scripting (XSS) vulnerabilities |
| Recon Pi | `x1mdev/reconpi` | A lightweight recon tool that performs extensive reconnaissance with the latest tools using a Raspberry Pi. |
| requestcatcher | [link](https://requestcatcher.com/) | Request Catcher will create a subdomain on which you can test an application. All requests sent to any path on the subdomain are forwarded to your browser in... |
| RF Swift | `penthertz/rf-swift` | A powerful multi-platform RF toolbox that deploys specialized radio tools in seconds on Linux, Windows, and macOS—supporting x86_64, ARM64 (Raspberry Pi, App... |
| webhook.site | [link](https://webhook.site) | Webhook.site allows you to easily test, inspect, forward and create Custom Actions for any incoming HTTP request or e-mail. |

---

*All tools are for authorized testing only. Maintenance status (💤) is a hint —
check each repo's recent commits before depending on it. When a tool and a Burp
extension overlap, prefer the one you can validate by hand.*
