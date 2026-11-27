# CVE Watch

Local web app for keeping watch on recent CVEs, aimed at pentesting.

## Install and run (Linux)

### Without Docker

Requirements: Python 3.9+ with the `venv` module.

Create a venv, then:
```bash
chmod +x run.sh
./run.sh      # installs the dependencies on first run, then starts
```

Then open http://127.0.0.1:6060 in a browser.

### With Docker

```bash
docker compose -f docker/docker-compose.yml up -d --build
```

Details and options: [docker/README.md](docker/README.md).

On startup, if the last update is older than today, the data is refreshed in the
background (the interface stays usable, progress is shown in the top right).
The **↻** button forces a refresh.

Everything is driven from the top bar, there is no side menu:
**CVE WATCH** goes back to home · **PoC** only shows vulnerabilities with a public exploit ·
**Severity**, **Sort** and **Search over…** are dropdowns · then four square buttons:
**♥** favourites, **wand** magic filters, **key** NVD API key, **↻** update.

Pages: **Trending** (home: the 20 CVEs with the most starred GitHub PoCs; a CVE appears
only once there, its repositories being grouped under the most starred one; refreshed
every 6 h) and the **result list**, which appears as soon as a search or a filter is applied.
The **heart** switches to the favourites (never purged) and back.

**Single time window**: the **Search over…** menu drives the window of the PoCs shown on
the home page, the period of the list and the depth queried from the NVD. Landing on the
home page (or clicking **CVE WATCH**) sets it to **3 months**; starting a new search brings
it back to **1 month**. The Trending result is cached separately for each period.

On a Trending card, the featured repository is the **most starred PoC of the CVE, across all
sources** — not just the one spotted by the GitHub search, which only sees repositories
created inside the window. Without that merge, the card announced fewer stars than the
detail panel for the same vulnerability (php2shell: 1092 on the card against 1999 in the
detail). The page ranking follows the stars actually displayed.

Search: only the search bar queries the NVD API; **PoC** and **Severity** merely filter what
is already in the database. The **Search over…** menu sets both the depth queried from the
NVD and the period shown in the list (**1 month** by default, up to 3 years).
The period always refers to the vulnerability's publication date.
- Rough timings without an NVD key, over 6 months: nginx ~7 s, microsoft ~15 s, windows ~35 s.
- With a key, the search is split into date ranges (small, fast responses): measured on
  "drupal" / 3 years, 25 s against 75 s before, where the single request sometimes timed
  out. A failed range no longer cancels the search: the results obtained are kept, the
  interface reports "NVD partially unavailable" and running it again completes the set
  (a partial search is not cached).

**Strict search** (the **Strict** checkbox, next to **PoC**): narrows down to what really
concerns the technology. The rule adapts to the kind of technology and **never returns an
empty list**:

| Tier | When | Criterion | Examples |
|---|---|---|---|
| 1 | A vendor carries the technology's name | the technology is the **vulnerable product** | wordpress 5744 → 9 (core, without plugins), nginx 41 → 6, joomla 94 → 58 |
| 2 | No vendor (protocol, service) | the technology is **named up front** in the description, not mentioned in passing | smb 334 → 282, active directory 298 → 97, ldap 67 → 47 |
| 0 | Neither | the normal result is kept | windows, f5, citrix (already precise) |

Tier 1 relies on the **vendor** of the affected product: plugins have their author as
vendor, not the project. When the vendor does not carry the technology's name (nginx is
published by F5, Windows by Microsoft, Joomla by "Joomla! Project"), the match is declared
in `PRODUCT_VENDOR` in [tags.py](tags.py). Strict mode also applies to magic filters.

**Magic filters** (wand button): predefined searches grouping several technologies to match
a test scenario. One click runs the NVD search for all of its technologies and shows the
CVEs matching any one of them; the other filters (PoC, severity…) apply on top.

By default: **Active Directory**, 20 key technologies for privilege escalation in an Active
Directory environment. ~3-4 min on the first run without an NVD key (6 months), then cached
for 12 h.

## Configuration (environment variables)

| Variable | Default | Role |
|---|---|---|
| `VEILLE_DAYS` | `5` | History kept (days) |
| `NVD_API_KEY` | – | Optional ([free](https://nvd.nist.gov/developers/request-an-api-key)): searches ~8× faster. Can also be entered in the interface (the **key** button), in which case it is stored in the database and takes precedence over this variable |
| `GITHUB_TOKEN` | – | Optional, avoids the GitHub rate limit |
| `VEILLE_HOST` / `VEILLE_PORT` | `127.0.0.1` / `6060` | Listen address |

Example: `VEILLE_PORT=8080 NVD_API_KEY=xxxx ./run.sh`
