package main

import (
	"bufio"
	"fmt"
	"os"
        "os/exec"
        "path/filepath"
	"sort"
	"strings"
	"time"
)

// ============================================================
// Data source: placeholder for passive collection
// In the real tool, replace this function with a call to subfinder
// or an HTTP request to crt.sh / HackerTarget
// ============================================================

// passiveCollect runs subfinder and returns its output as a slice of subdomains.
// subfinder must be installed and available in PATH.
func passiveCollect(domain string) []string {
	cmd := exec.Command("subfinder", "-d", domain, "-silent")
	out, err := cmd.Output()
	if err != nil {
		fmt.Printf("[!] subfinder failed: %v\n", err)
		return nil
	}

	var subs []string
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			subs = append(subs, line)
		}
	}
	return subs
}
// resolveWithDnsx pipes subdomains through dnsx for DNS resolution
// dnsx handles wildcard filtering automatically with -auto-wildcard
func resolveWithDnsx(subs []string) (clean []string, noise []string) {
	if len(subs) == 0 {
		return nil, nil
	}

	// Build input: one subdomain per line
	input := strings.Join(subs, "\n")

	cmd := exec.Command("dnsx", "-silent", "-a", "-resp", "-auto-wildcard")
	cmd.Stdin = strings.NewReader(input)

	out, err := cmd.Output()
	if err != nil {
		fmt.Printf("[!] dnsx failed: %v\n", err)
		return nil, subs // fallback: treat all as noise
	}

	// dnsx -resp outputs "subdomain [IP]" format
	// Parse it to separate resolved from unresolved
	resolved := make(map[string]bool)
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		// Extract subdomain (first field before space)
		parts := strings.Fields(line)
		if len(parts) > 0 {
			resolved[parts[0]] = true
		}
	}

	for _, s := range subs {
		if resolved[s] {
			clean = append(clean, s)
		} else {
			noise = append(noise, s)
		}
	}
	return
}
// collectURLsWithGau fetches historical URLs from public archives via gau
func collectURLsWithGau(domain string) []string {
	cmd := exec.Command("gau", domain, "--subs", "--blacklist", "png,jpg,jpeg,gif,css,svg,woff,ttf,ico,mp4,mp3")
	out, err := cmd.Output()
	if err != nil {
		fmt.Printf("[!] gau failed: %v\n", err)
		return nil
	}

	seen := make(map[string]bool)
	var urls []string
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !seen[line] {
			seen[line] = true
			urls = append(urls, line)
		}
	}
	return urls
}
// probeWithHttpx checks URL liveness via httpx
func probeWithHttpx(urls []string) (live []string, dead []string) {
	if len(urls) == 0 {
		return nil, nil
	}

	cmd := exec.Command("httpx", "-silent", "-mc", "200,403", "-no-color")
	cmd.Stdin = strings.NewReader(strings.Join(urls, "\n"))

	out, err := cmd.Output()
	if err != nil {
		fmt.Printf("[!] httpx failed: %v\n", err)
		return nil, urls
	}

	liveSet := make(map[string]bool)
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			liveSet[line] = true
		}
	}

	for _, u := range urls {
		if liveSet[u] {
			live = append(live, u)
		} else {
			dead = append(dead, u)
		}
	}
	return
}
// loadPreviousClean reads the previous clean subdomain list from a snapshot file.
func loadPreviousClean(domain string) map[string]bool {
	prev := make(map[string]bool)
	f, err := os.Open(domain + "_latest.txt")
	if err != nil {
		return prev // no previous run
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			prev[line] = true
		}
	}
	return prev
}

// saveCleanSnapshot writes the current clean subdomains for next run's diff.
func saveCleanSnapshot(domain string, cleanSubs []string) {
	f, err := os.Create(domain + "_latest.txt")
	if err != nil {
		return
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	defer w.Flush()
	for _, s := range cleanSubs {
		fmt.Fprintln(w, s)
	}
}
// ============================================================
// File output: clean data at top, noise at bottom, clear headings
// ============================================================

func writeResultFile(domain string, cleanSubs, noiseSubs, liveURLs, deadURLs []string) error {
	filename := domain + ".txt"

	f, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer f.Close()

	w := bufio.NewWriter(f)
	defer w.Flush()

	// ---------- Header ----------
	fmt.Fprintf(w, "========================================\n")
	fmt.Fprintf(w, "Passive Enumeration Report\n")
	fmt.Fprintf(w, "Target Domain: %s\n", domain)
	fmt.Fprintf(w, "Generated: %s\n", time.Now().Format(time.RFC3339))
	fmt.Fprintf(w, "========================================\n\n")

	// ---------- Part 1: Clean / Useful ----------
	fmt.Fprintf(w, "========== CLEAN / USEFUL DATA ==========\n\n")

	fmt.Fprintf(w, "--- Live Subdomains (DNS resolution succeeded) ---\n")
	if len(cleanSubs) == 0 {
		fmt.Fprintf(w, "(none)\n")
	} else {
		for _, s := range cleanSubs {
			fmt.Fprintf(w, "%s\n", s)
		}
	}
	fmt.Fprintf(w, "\n")

	fmt.Fprintf(w, "--- Live URLs (HTTP 200/403) ---\n")
	if len(liveURLs) == 0 {
		fmt.Fprintf(w, "(none)\n")
	} else {
		for _, u := range liveURLs {
			fmt.Fprintf(w, "%s\n", u)
		}
	}
	fmt.Fprintf(w, "\n")

	// ---------- Part 2: Noise ----------
	fmt.Fprintf(w, "========== NOISE (filtered out) ==========\n\n")

	fmt.Fprintf(w, "--- Dead Subdomains (DNS resolution failed) ---\n")
	if len(noiseSubs) == 0 {
		fmt.Fprintf(w, "(none)\n")
	} else {
		for _, s := range noiseSubs {
			fmt.Fprintf(w, "%s\n", s)
		}
	}
	fmt.Fprintf(w, "--- Dead URLs (non-200/403 or unreachable) ---\n")
	fmt.Fprintf(w, "Total: %d (list omitted to reduce noise)\n", len(deadURLs))

	if len(deadURLs) > 0 {
	    deadFile, _ := os.Create(domain + "_dead_urls.txt")
	    if deadFile != nil {
	        for _, u := range deadURLs {
	            fmt.Fprintln(deadFile, u)
	        }
	        deadFile.Close()
	    }
	}

	return nil
}

// ============================================================
// Terminal output
// ============================================================

func printToTerminal(domain string, cleanSubs, noiseSubs, liveURLs, deadURLs []string) {
	fmt.Println()
	fmt.Printf("========================================\n")
	fmt.Printf("  Report for: %s\n", domain)
	fmt.Printf("========================================\n\n")

	fmt.Println("========== CLEAN / USEFUL ==========")
	fmt.Println("--- Live Subdomains ---")
	if len(cleanSubs) == 0 {
		fmt.Println("  (none)")
	}
	for _, s := range cleanSubs {
		fmt.Printf("  [OK] %s\n", s)
	}

	fmt.Println("\n--- Live URLs ---")
	if len(liveURLs) == 0 {
		fmt.Println("  (none)")
	}
	for _, u := range liveURLs {
		fmt.Printf("  [LIVE] %s\n", u)
	}

	fmt.Println("\n========== NOISE (filtered) ==========")
	fmt.Println("--- Dead Subdomains ---")
	if len(noiseSubs) == 0 {
		fmt.Println("  (none)")
	}
	for _, s := range noiseSubs {
		fmt.Printf("  [DEAD] %s\n", s)
	}

	fmt.Println("\n--- Dead URLs ---")
	if len(deadURLs) == 0 {
		fmt.Println("  (none)")
	}
	for _, u := range deadURLs {
		fmt.Printf("  [DEAD] %s\n", u)
	}

	fmt.Printf("\n[*] Report saved to: %s.txt\n", domain)
}
// checkDependency verifies a tool exists and is up to date.
// If missing, asks the user to install. If outdated, asks to update.
func checkDependency(name string, installCmd []string, versionFlag string) bool {
	path, err := exec.LookPath(name)
	if err != nil {
		// Tool not found
		fmt.Printf("[!] %s not found in PATH.\n", name)
		fmt.Printf("[?] Install %s now? (Y/N): ", name)
		reader := bufio.NewReader(os.Stdin)
		answer, _ := reader.ReadString('\n')
		answer = strings.TrimSpace(strings.ToLower(answer))
		if answer != "y" {
			fmt.Printf("[*] Skipping %s. Some features may not work.\n", name)
			return false
		}
		return runInstall(name, installCmd)
	}

	// Tool exists — check version
	out, err := exec.Command(path, versionFlag).Output()
	if err != nil {
		// Some tools print version to stderr; try combined output
		out, _ = exec.Command(path, versionFlag).CombinedOutput()
	}
	versionLine := strings.TrimSpace(string(out))
	if versionLine != "" {
		fmt.Printf("[*] Found %s: %s\n", name, firstLine(versionLine))
	}

	// We don't have a reliable "latest version" API for all tools,
	// so just report what's installed. User can update manually if needed.
	return true
}

// runInstall executes the install command and reports success/failure.
func runInstall(name string, installCmd []string) bool {
	fmt.Printf("[*] Installing %s...\n", name)
	cmd := exec.Command(installCmd[0], installCmd[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Printf("[!] Failed to install %s: %v\n", name, err)
		return false
	}
	fmt.Printf("[+] %s installed successfully.\n", name)
	return true
}

// firstLine returns the first line of a multi-line string.
func firstLine(s string) string {
	if idx := strings.Index(s, "\n"); idx != -1 {
		return s[:idx]
	}
	return s
}

// ============================================================
// main
// ============================================================

func main() {
		// ---------- Dependency check ----------
	fmt.Println("[*] Checking dependencies...")
	deps := []struct {
		name       string
		installCmd []string
		versionFlag string
	}{
		{"subfinder", []string{"go", "install", "-v", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"}, "-version"},
		{"dnsx", []string{"go", "install", "-v", "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"}, "-version"},
		{"gau", []string{"go", "install", "github.com/lc/gau/v2/cmd/gau@latest"}, "--version"},
		{"httpx", []string{"go", "install", "-v", "github.com/projectdiscovery/httpx/cmd/httpx@latest"}, "-version"},
	}

	for _, d := range deps {
		if !checkDependency(d.name, d.installCmd, d.versionFlag) {
			fmt.Printf("[!] %s is required for full functionality.\n", d.name)
		}
	}
	fmt.Println()
	if len(os.Args) < 2 {
		fmt.Println("Usage: cleanenum <domain>")
		fmt.Println("Example: cleanenum example.com")
		os.Exit(1)
	}

	domain := strings.TrimSpace(os.Args[1])
	// Clean up input: remove https:// prefix and any path
	domain = strings.TrimPrefix(domain, "https://")
	domain = strings.TrimPrefix(domain, "http://")
	if idx := strings.Index(domain, "/"); idx != -1 {
		domain = domain[:idx]
	}

	// ---------- Check if report already exists, ask user ----------
	filename := domain + ".txt"
	if _, err := os.Stat(filename); err == nil {
		fmt.Printf("[!] A report for '%s' already exists (%s).\n", domain, filename)
		fmt.Print("[?] Do you want to run this site again? (Y/N): ")

		reader := bufio.NewReader(os.Stdin)
		answer, _ := reader.ReadString('\n')
		answer = strings.TrimSpace(strings.ToLower(answer))

		if answer != "y" {
			fmt.Println("[*] Aborted. Existing report kept.")
			os.Exit(0)
		}
		fmt.Println("[*] Overwriting existing report...")
		fmt.Println()
	}

	// ---------- 1. Passive subdomain collection ----------
	fmt.Printf("[*] Passive collecting subdomains for: %s\n", domain)
	rawSubs := passiveCollect(domain)
	// Deduplicate
	seen := make(map[string]bool)
	var uniqueSubs []string
	for _, s := range rawSubs {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			uniqueSubs = append(uniqueSubs, s)
		}
	}
	sort.Strings(uniqueSubs)
	fmt.Printf("[*] Collected %d raw subdomains\n", len(uniqueSubs))

	// ---------- 2. Filter: resolvable to clean, dead to noise ----------
	fmt.Println("[*] Filtering (DNS resolution check)...")
	cleanSubs, noiseSubs := resolveWithDnsx(uniqueSubs)
	fmt.Printf("[*] Clean subdomains: %d\n", len(cleanSubs))
	fmt.Printf("[*] Dead/noise subdomains: %d\n", len(noiseSubs))

	// ---------- Diff against previous run ----------
	prevClean := loadPreviousClean(domain)
	var newSubs []string
	for _, s := range cleanSubs {
		if !prevClean[s] {
			newSubs = append(newSubs, s)
		}
	}
	if len(newSubs) > 0 {
		fmt.Println("\n========== NEW SINCE LAST RUN ==========")
		for _, s := range newSubs {
			fmt.Printf("  [NEW] %s\n", s)
		}
		fmt.Println("=========================================")
	} else if len(prevClean) > 0 {
		fmt.Println("\n[*] No new subdomains since last run.")
	}

	// Save snapshot for next time
	saveCleanSnapshot(domain, cleanSubs)

	// ---------- 3. Historical URL collection via gau ----------
	fmt.Println("[*] Collecting historical URLs via gau...")
	rawURLs := collectURLsWithGau(domain)
	fmt.Printf("[*] Collected %d raw URLs\n", len(rawURLs))

	// ---------- 4. URL liveness probing via httpx ----------
	var liveURLs, deadURLs []string
	if len(rawURLs) > 0 {
	    fmt.Println("[*] Probing URLs for liveness via httpx...")
	    liveURLs, deadURLs = probeWithHttpx(rawURLs)
	    fmt.Printf("[*] Live URLs: %d\n", len(liveURLs))
	    fmt.Printf("[*] Dead URLs: %d\n", len(deadURLs))
	}
	// ---------- 5. Terminal output ----------
	printToTerminal(domain, cleanSubs, noiseSubs, liveURLs, deadURLs)

	// ---------- 6. Save report file ----------
	fmt.Println("[*] Saving report to file...")
	if err := writeResultFile(domain, cleanSubs, noiseSubs, liveURLs, deadURLs); err != nil {
		fmt.Printf("[!] Error writing file: %v\n", err)
		os.Exit(1)
	}

	absPath, _ := filepath.Abs(filename)
	fmt.Printf("[+] Done. File: %s\n", absPath)
}
