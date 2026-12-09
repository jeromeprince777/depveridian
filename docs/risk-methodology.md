# Depveridian Risk Assessment Methodology

Depveridian uses an **evidence-backed, multi-signal risk model** designed for auditability rather than opaque scoring.

## 1. Signal Categories

Every finding is classified into one of five distinct buckets so consumers and CI gates never confuse missing data or heuristics with confirmed vulnerabilities:

1. **Confirmed Security Findings:** Verified facts backed by authoritative sources (e.g., confirmed OSV advisory matching an exact resolved version; known yanked/deprecated release).
2. **Policy Violations:** Rule failures defined by the organization's `depveridian.yaml` (e.g., disallowed registry, disallowed license, expired exception, un-updated lockfile).
3. **Heuristic Warnings:** Signals requiring developer judgment (e.g., high name similarity to a popular reference package, very recently published package, missing source repository URL).
4. **Missing Information / Incomplete Coverage:** Unresolved version ranges without a lockfile, ambiguous import-to-distribution mappings, or unknown license metadata.
5. **Operational Failures:** Registry timeouts, HTTP 5xx errors, or HTTP 429 rate limits (`REGISTRY_UNAVAILABLE`, `RATE_LIMITED`).

## 2. Severity Levels

| Severity | Meaning |
|---|---|
| `CRITICAL` | Confirmed critical advisory or verified critical supply-chain violation (e.g., missing/nonexistent public package on strict install gate, critical CVSS/advisory) |
| `HIGH` | Confirmed high-severity advisory, nonexistent requested version, or high-confidence policy failure |
| `MEDIUM` | Moderate vulnerability, strong typosquatting similarity heuristic, yanked/deprecated package, or missing lockfile sync |
| `LOW` | Low-severity advisory or minor metadata hygiene signal (e.g., missing repository URL, recent publication age) |
| `INFO` | Informational observation (e.g., non-registry Git/path dependency, stale-cache notice, license metadata note) |
| `UNKNOWN` | Inconclusive check due to operational failure or unresolved dependency scope |

## 3. Limitations of Heuristic Signals

- **Not a Probability:** Heuristic signals and any summary indicators are **not** statistically validated probabilities of compromise.
- **No Single-Signal Malware Claims:** Package age, low download counts, name similarity, or missing repository URLs alone are **never** treated as proof of malicious intent.
- **Separation of Registry and Vulnerability Checks:** A package with zero known OSV advisories is reported as having *no known vulnerabilities detected within current scan scope*, never as "guaranteed safe."
