# NPM Security Analyzer

A simple command-line tool that scans local directories for malicious and risky npm packages in `package.json` files. Uses a comprehensive threat database to identify potentially harmful npm dependencies in your projects.

## ✨ Features

- **Directory Scanning**: Recursively scan all package.json files in any directory
- **Threat Detection**: Identifies malicious, risky, and safe npm packages  
- **Color-coded Output**: Clear visual indicators for different threat levels
- **Exit Codes**: Proper exit codes for CI/CD integration
- **Built-in Database**: No external database files required

## 🚀 Installation

### Prerequisites
- Go 1.16 or higher

### Build from Source
```bash
git clone <repository-url>
cd npm-malware-scanner
```

## 📖 Usage

### Directory Scanning
```bash
# Scan a directory recursively
go run scanner.go --folder ./my-project

# Short form
go run scanner.go -F ./my-project

# Scan current directory  
go run scanner.go -F .
```

### Command Options
- `--folder <path>`: Directory path to scan recursively
- `-F <path>`: Short form for directory scanning

### Examples
```bash
# Scan a React project
go run scanner.go --folder ./my-react-app

# Scan node_modules and project files
go run scanner.go -F ./my-workspace

# Quick current directory scan
go run scanner.go -F .
```

## 📊 Output Format

```
Directory Analysis Summary
=========================
Target Directory: ./my-project
Manifest files analyzed: 15
Total dependencies examined: 247

✓ Safe packages: 245
⚠ Risky packages: 2  
✗ Malicious packages: 0

CAUTION: Risky packages identified!
Analysis completed in 1.23s
```

## 🎯 Exit Codes

- `0`: All packages are safe
- `1`: Risky or malicious packages detected

## 🔍 Detection Categories

### Malicious Packages
- Packages explicitly listed as threats in the database
- Immediate security concern

### Risky Packages  
- Packages with known vulnerabilities
- Version ranges that may include vulnerable releases

### Safe Packages
- Packages with no known security issues

## 🛠️ Technical Details

- **Language**: Go
- **Database**: Built-in threat intelligence
- **Scanning**: Recursive directory traversal
- **Performance**: Fast local file processing

## 🔧 Troubleshooting

**No package.json Files Found**
- Ensure the directory contains package.json files
- Check that files are named exactly `package.json` (case-sensitive)
- Verify the directory path exists and is accessible

**Permission Errors**
- Ensure you have read permissions for the target directory
- Try running from a different directory if needed

## 📝 License

This project is licensed under the MIT License.

## 🚨 Security

For comprehensive security audits of your dependencies and supply chain, contact security professionals for detailed analysis.

---

**⚠️ Disclaimer**: This tool is for security research and defensive purposes only. Always verify results and follow responsible disclosure practices.