# BP-Recon (Bug Bounty Passive Reconnaissance)

A lightweight, automated passive reconnaissance tool designed for bug bounty hunters. It collects subdomains and historical URLs, filters out dead/wildcard noise, and outputs a clean, actionable report.

## Features
- **Passive Subdomain Collection**: Uses `subfinder` to query multiple passive sources.
- **Wildcard & Dead Filtering**: Uses `dnsx` to filter out dead domains and wildcard false positives.
- **Historical URL Harvesting**: Uses `gau` to pull archived URLs and parameters.
- **Liveness Probing**: Uses `httpx` to check which URLs are currently alive (returns 200/403).
- **Noise Reduction**: Outputs live, useful data at the top and filters dead noise to a separate section.
- **Diffing**: Shows newly discovered subdomains compared to the previous run.

## Prerequisites
BP-Recon requires the following tools to be installed and in your PATH:
- [subfinder](https://github.com/projectdiscovery/subfinder)
- [dnsx](https://github.com/projectdiscovery/dnsx)
- [gau](https://github.com/lc/gau)
- [httpx](https://github.com/projectdiscovery/httpx) *(Note: If on Kali, ensure you are using the ProjectDiscovery version, e.g., `httpx-toolkit`)*

*Note: The tool will automatically check for these dependencies and prompt you to install them if they are missing.*

## Installation
```bash
git clone https://github.com/LeO-starops/BP-Recon.git
cd BP-Recon
go build -o BP-Recon .
```
## Usage
```bash
./BP-Recon <target-domain>
```
## Example
```bash
./BP-Recon hackerone.com
```
## Output
```bash
*Displays clean results and noise directly in the terminal.
*Saves a full report to <target-domain>.txt.
*Prompts for confirmation (Y/N) if a report for that domain already exists.
```



