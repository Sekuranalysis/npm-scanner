package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io/ioutil"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// ThreatRecord holds information about a malicious package
type ThreatRecord struct {
	Name       string `json:"package_name"`
	Ver        string `json:"version"`
	ThreatType string `json:"reason"`
}

// NodePackageManifest represents the structure of package.json
type NodePackageManifest struct {
	Deps         map[string]string `json:"dependencies"`
	DevDeps      map[string]string `json:"devDependencies"`
	PeerDeps     map[string]string `json:"peerDependencies"`
	OptionalDeps map[string]string `json:"optionalDependencies"`
}

// AnalysisReport contains the results of scanning a package file
type AnalysisReport struct {
	Path       string
	SafeCount  int
	RiskyCount int
	BadCount   int
	Alerts     []string
}

// VulnerabilityDetector manages threat intelligence and package analysis
type VulnerabilityDetector struct {
	threatDB            []ThreatRecord
	knownMaliciousNames map[string]bool
	vulnerableVersions  map[string]string // pkg@ver -> vuln_ver
	riskyPackageNames   map[string]bool
	mutex               sync.RWMutex
}

// CreateDetector initializes a new vulnerability detector instance
func CreateDetector(dbPath string) (*VulnerabilityDetector, error) {
	rawData, readErr := ioutil.ReadFile(dbPath)
	if readErr != nil {
		return nil, fmt.Errorf("cannot load threat database: %v", readErr)
	}

	var threatEntries []ThreatRecord
	if parseErr := json.Unmarshal(rawData, &threatEntries); parseErr != nil {
		return nil, fmt.Errorf("threat database parsing failed: %v", parseErr)
	}

	detector := &VulnerabilityDetector{
		threatDB:            threatEntries,
		knownMaliciousNames: make(map[string]bool),
		vulnerableVersions:  make(map[string]string),
		riskyPackageNames:   make(map[string]bool),
	}

	// Pre-build lookup indices for performance
	for _, threat := range threatEntries {
		if threat.ThreatType == "MALWARE" {
			detector.knownMaliciousNames[threat.Name] = true
			lookupKey := fmt.Sprintf("%s@%s", threat.Name, threat.Ver)
			detector.vulnerableVersions[lookupKey] = threat.Ver
		} else if threat.ThreatType == "SUSPICIOUS" {
			detector.riskyPackageNames[threat.Name] = true
		}
	}

	return detector, nil
}

// FindBadVersions retrieves all malicious versions for a given package name
func (d *VulnerabilityDetector) FindBadVersions(pkgName string) []string {
	d.mutex.RLock()
	defer d.mutex.RUnlock()

	// Collect unique versions to avoid duplicates
	uniqueVersions := make(map[string]bool)
	for _, threat := range d.threatDB {
		if threat.Name == pkgName && threat.ThreatType == "MALWARE" {
			uniqueVersions[threat.Ver] = true
		}
	}

	// Build sorted slice from map keys
	var versionList []string
	for ver := range uniqueVersions {
		versionList = append(versionList, ver)
	}

	// Return alphabetically sorted list
	sort.Strings(versionList)
	return versionList
}

// EvaluatePackageRisk analyzes a package name and version for security risks
func (d *VulnerabilityDetector) EvaluatePackageRisk(pkgName, pkgVersion string) (string, string) {
	d.mutex.RLock()
	defer d.mutex.RUnlock()

	// Determine if version specification is dynamic/ranged
	isDynamicVersion := func(ver string) bool {
		if ver == "" || ver == "*" {
			return true
		}
		// Detect semantic version ranges and wildcards
		return strings.ContainsAny(ver, "^~><=") || strings.Contains(ver, "latest") || strings.Contains(ver, "x") || strings.Contains(ver, "X")
	}

	// First priority: check for known malicious packages
	if d.knownMaliciousNames[pkgName] {
		if isDynamicVersion(pkgVersion) {
			// Dynamic versions may include vulnerable releases
			badVersions := d.FindBadVersions(pkgName)
			if len(badVersions) > 0 {
				return "suspicious", fmt.Sprintf("(vulnerable versions: %s)", strings.Join(badVersions, ", "))
			}
			return "suspicious", "(version range allows vulnerable versions)"
		}

		// Test for exact vulnerable version match
		versionKey := fmt.Sprintf("%s@%s", pkgName, pkgVersion)
		if badVersion, found := d.vulnerableVersions[versionKey]; found {
			return "malware", badVersion
		}

		// Known malicious package but different version - still risky
		badVersions := d.FindBadVersions(pkgName)
		if len(badVersions) > 0 {
			return "suspicious", fmt.Sprintf("vulnerable versions: %s", strings.Join(badVersions, ", "))
		}
	}

	// Second priority: check for packages marked as risky
	if d.riskyPackageNames[pkgName] {
		if isDynamicVersion(pkgVersion) {
			return "suspicious", "(version range)"
		}
		return "suspicious", ""
	}

	// Edge case: dynamic versions of packages with any malicious history
	if isDynamicVersion(pkgVersion) {
		// Search through all threats for this package
		for _, threat := range d.threatDB {
			if threat.Name == pkgName && threat.ThreatType == "MALWARE" {
				badVersions := d.FindBadVersions(pkgName)
				if len(badVersions) > 0 {
					return "suspicious", fmt.Sprintf("(vulnerable versions: %s)", strings.Join(badVersions, ", "))
				}
				return "suspicious", "(version range allows vulnerable versions)"
			}
		}
	}

	return "clean", ""
}

// AnalyzeDirectory recursively examines all package.json files in a directory
func (d *VulnerabilityDetector) AnalyzeDirectory(dirPath string) error {
	var packageFiles []string

	// Walk through the directory to find all package.json files
	err := filepath.Walk(dirPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Name() == "package.json" {
			packageFiles = append(packageFiles, path)
		}
		return nil
	})

	if err != nil {
		return fmt.Errorf("directory traversal failed for %s: %v", dirPath, err)
	}

	if len(packageFiles) == 0 {
		fmt.Printf("No package.json files discovered in %s\n", dirPath)
		return nil
	}

	safePackages := 0
	riskyPackages := 0
	maliciousPackages := 0
	totalPackagesAnalyzed := 0

	// Process each discovered package.json file
	for idx, manifestPath := range packageFiles {
		report, analysisErr := d.processManifestFile(manifestPath, idx+1)
		if analysisErr != nil {
			fmt.Printf("Analysis failed for %s: %v\n", manifestPath, analysisErr)
			continue
		}

		safePackages += report.SafeCount
		riskyPackages += report.RiskyCount
		maliciousPackages += report.BadCount
		totalPackagesAnalyzed += report.SafeCount + report.RiskyCount + report.BadCount
	}

	// Display comprehensive analysis results
	fmt.Printf("\n\nDirectory Analysis Summary\n")
	fmt.Printf("=========================\n")
	fmt.Printf("Target Directory: %s\n", dirPath)
	fmt.Printf("Manifest files analyzed: %d\n", len(packageFiles))
	fmt.Printf("Total dependencies examined: %d\n\n", totalPackagesAnalyzed)
	fmt.Printf("✓ Safe packages: %d\n", safePackages)
	fmt.Printf("⚠ Risky packages: %d\n", riskyPackages)
	fmt.Printf("✗ Malicious packages: %d\n\n", maliciousPackages)

	if riskyPackages > 0 || maliciousPackages > 0 {
		if maliciousPackages > 0 {
			fmt.Printf("SECURITY ALERT: Malicious packages detected!\n")
			os.Exit(1)
		} else {
			fmt.Printf("CAUTION: Risky packages identified!\n")
			os.Exit(1)
		}
	} else {
		fmt.Printf("✓ All packages appear to be safe.\n")
	}

	return nil
}

// processManifestFile analyzes a single package.json file for security threats
func (d *VulnerabilityDetector) processManifestFile(manifestPath string, sequenceNum int) (AnalysisReport, error) {
	fileContent, readErr := ioutil.ReadFile(manifestPath)
	if readErr != nil {
		return AnalysisReport{}, fmt.Errorf("manifest file read error %s: %v", manifestPath, readErr)
	}

	var manifest NodePackageManifest
	if parseErr := json.Unmarshal(fileContent, &manifest); parseErr != nil {
		return AnalysisReport{}, fmt.Errorf("manifest parsing failed: %v", parseErr)
	}

	report := AnalysisReport{
		Path:   manifestPath,
		Alerts: []string{},
	}

	// Aggregate all dependency types into single collection
	dependencyMap := make(map[string]string)
	for pkgName, pkgVer := range manifest.Deps {
		dependencyMap[pkgName] = pkgVer
	}
	for pkgName, pkgVer := range manifest.DevDeps {
		dependencyMap[pkgName] = pkgVer
	}
	for pkgName, pkgVer := range manifest.PeerDeps {
		dependencyMap[pkgName] = pkgVer
	}
	for pkgName, pkgVer := range manifest.OptionalDeps {
		dependencyMap[pkgName] = pkgVer
	}

	// Evaluate security risk for each dependency
	for packageName, packageVersion := range dependencyMap {
		riskLevel, additionalInfo := d.EvaluatePackageRisk(packageName, packageVersion)
		switch riskLevel {
		case "malware":
			report.BadCount++
			report.Alerts = append(report.Alerts, fmt.Sprintf("\033[31m✗ THREAT:\033[0m %s@%s (%s)", packageName, packageVersion, additionalInfo))
		case "suspicious":
			report.RiskyCount++
			// Check for version range formatting
			hasVersionPattern := func(v string) bool {
				if v == "" || v == "*" {
					return true
				}
				return strings.ContainsAny(v, "^~><=") || strings.Contains(v, "latest") || strings.Contains(v, "x") || strings.Contains(v, "X")
			}

			if hasVersionPattern(packageVersion) {
				versionDisplay := packageVersion
				if packageVersion == "" {
					versionDisplay = "*"
				}
				report.Alerts = append(report.Alerts, fmt.Sprintf("\033[33m⚠ WARNING:\033[0m %s@%s %s", packageName, versionDisplay, additionalInfo))
			} else {
				report.Alerts = append(report.Alerts, fmt.Sprintf("\033[33m⚠ WARNING:\033[0m %s@%s %s", packageName, packageVersion, additionalInfo))
			}
		case "clean":
			report.SafeCount++
		}
	}

	// Display file-specific results
	fmt.Printf("\n[%d] %s\n", sequenceNum, manifestPath)
	for _, alert := range report.Alerts {
		fmt.Printf("    %s\n", alert)
	}
	fmt.Printf("  → %d safe, %d risky, %d malicious\n", report.SafeCount, report.RiskyCount, report.BadCount)

	return report, nil
}

func main() {
	// Configure command line parameters
	directoryPath := flag.String("folder", "", "Target directory path for recursive package.json analysis")
	dirPathShort := flag.String("F", "", "Target directory path for recursive package.json analysis (abbreviated)")
	flag.Parse()

	// Threat intelligence database location
	threatDatabasePath := "malware_predictions.json"

	// Resolve directory argument from either flag format
	targetDirectory := *directoryPath
	if targetDirectory == "" {
		targetDirectory = *dirPathShort
	}

	if targetDirectory != "" {
		// Initialize vulnerability detection system
		detector, initErr := CreateDetector(threatDatabasePath)
		if initErr != nil {
			log.Fatalf("Detector initialization failed: %v", initErr)
		}

		analysisStart := time.Now()
		if analysisErr := detector.AnalyzeDirectory(targetDirectory); analysisErr != nil {
			log.Fatalf("Directory analysis failed: %v", analysisErr)
		}
		fmt.Printf("\nAnalysis completed in %v\n", time.Since(analysisStart))
	} else {
		// Display help information
		fmt.Println("Usage:")
		fmt.Println("  go run scanner.go --folder <directory_path>                  # Analyze local directory")
		fmt.Println("  go run scanner.go -F <directory_path>                        # Analyze local directory (short)")
		fmt.Println("")
		fmt.Println("Examples:")
		fmt.Println("  go run scanner.go --folder ./my-project")
		fmt.Println("  go run scanner.go -F ./my-project")
		os.Exit(1)
	}
}
