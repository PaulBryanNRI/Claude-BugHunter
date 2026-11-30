# Tooling Quick-Install

> Reference content for the `offensive-osint` skill. Originally §46 of the monolithic SKILL.md (refactored 2026-05-02 for size/load efficiency).

## 46. Tooling Quick-Install

One-liner installs for the most-used external recon tools. All assume Linux/Mac with go/python/git installed.

Every install is pinned to a reviewed version or commit (Go versions are also checked against sum.golang.org). Bump a pin deliberately after reviewing the upstream change — don't swap in `@latest`, `@master` or an unpinned clone.

### 46.1 Subdomain enumeration

```bash
# Subfinder (passive, fast)
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0

# Amass (thorough, slow)
go install github.com/owasp-amass/amass/v4/...@v4.2.0

# Assetfinder
go install github.com/tomnomnom/assetfinder@v0.1.1

# DNSx (resolution + brute)
go install github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1

# Puredns (brute-force with wildcard handling)
go install github.com/d3mondev/puredns/v2@v2.1.1
```

### 46.2 HTTP probing & enrichment

```bash
# httpx (tech-detect, status, JARM, favicon)
go install github.com/projectdiscovery/httpx/cmd/httpx@v1.12.0

# Gowitness (screenshots)
go install github.com/sensepost/gowitness@v0.0.0-20261011045312-601c84367aaf

# Aquatone (screenshots + clustering)
go install github.com/michenriksen/aquatone@v1.7.0
```

### 46.3 Vulnerability scanning

```bash
# Nuclei (template scanner)
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1
nuclei -ut    # update templates

# Naabu (port scan)
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.7.0

# Masscan (fast port scan; requires sudo)
git clone https://github.com/robertdavidgraham/masscan && cd masscan && git checkout 1.3.2 && make
```

### 46.4 Content discovery

```bash
# Ffuf (fuzzer / dirbuster)
go install github.com/ffuf/ffuf/v2@v2.3.0

# Gobuster
go install github.com/OJ/gobuster/v3@v3.8.2

# Feroxbuster (recursive content disco)
cargo install feroxbuster
```

### 46.5 JS / endpoint extraction

```bash
# Katana (crawler)
go install github.com/projectdiscovery/katana/cmd/katana@v1.8.0

# GoSpider
go install github.com/jaeles-project/gospider@v1.1.6

# LinkFinder (JS endpoint regex)
git clone https://github.com/GerbenJavado/LinkFinder && cd LinkFinder && git checkout 1debac5dace4724fd6187c06f133578dae51c86f && pip install -r requirements.txt

# Subjs (extract JS URLs from HTML)
go install github.com/lc/subjs@v1.0.1
```

### 46.6 Wayback / archive

```bash
# gau (get all urls from Wayback + others)
go install github.com/lc/gau/v2/cmd/gau@v2.2.4

# Waybackurls
go install github.com/tomnomnom/waybackurls@v0.1.0
```

### 46.7 Cloud / AWS

```bash
# AWS CLI
pip install awscli
# or: brew install awscli

# Cloud_enum (S3/Azure/GCP enum)
git clone https://github.com/initstring/cloud_enum && cd cloud_enum && git checkout 21af4f9b0899bebb8f0b6dd4c0839eec33d2bb19 && pip install .

# S3Scanner
pip install s3scanner

# CloudSploit
git clone https://github.com/aquasecurity/cloudsploit && cd cloudsploit && git checkout v3.9.0 && npm install
```

### 46.8 Identity / SSO

```bash
# o365creeper / o365enum
git clone https://github.com/gremwell/o365enum && git -C o365enum checkout 522a54c2b6178eabe1859171b51c08c88d87a6c3

# CredMaster (per-protocol auth probe)
git clone https://github.com/knavesec/CredMaster && git -C CredMaster checkout 0a79f34dd224f36b4b0c36236249f10759896b0d
```

### 46.9 Mobile

```bash
# google-play-scraper (Python)
pip install google-play-scraper

# androguard (APK static analysis)
pip install androguard
# or: brew install androguard

# apkleaks (secret scan in APK)
pip install apkleaks
```

### 46.10 TLS / cert

```bash
# sslyze
pip install sslyze

# testssl.sh
git clone https://github.com/drwetter/testssl.sh.git && git -C testssl.sh checkout f14f6610b86fa76735ec935a9b9d165e1eec51ee

# JARM
pip install pyjarm

# Cert-spotter / certgraph
go install github.com/lanrat/certgraph@v0.1.3
```

### 46.11 Misc utilities

```bash
# Anew (line-dedup that streams)
go install github.com/tomnomnom/anew@v0.1.1

# Gf (regex-based grep templates)
go install github.com/tomnomnom/gf@v0.0.0-20200618134122-dcd4c361f9f5

# Hakrawler (web crawler)
go install github.com/hakluke/hakrawler@v0.0.0-20260805040537-52a16fe61bd1

# Trufflehog (secret scanner)
go install github.com/trufflesecurity/trufflehog/v3@v3.100.1

# Gitleaks
go install github.com/zricethezav/gitleaks/v8@v8.30.1

# jq (JSON parsing)
sudo apt install jq    # or brew install jq
```

### 46.12 Frameworks / orchestration

```bash
# ProjectDiscovery's "PDTM" (manages the full PD toolkit)
go install -v github.com/projectdiscovery/pdtm/cmd/pdtm@v0.1.5
pdtm -install-all

# reconftw (scripted recon framework) — install.sh runs sudo and fetches many tools; read it first
git clone https://github.com/six2dez/reconftw && cd reconftw && git checkout v4.1 && less install.sh && ./install.sh

# Axiom (distributed recon on cloud nodes) — the configure script installs tooling; read it first
git clone https://github.com/pry0cc/axiom && cd axiom && git checkout 0.34 && ./interact/axiom-configure
```

---

