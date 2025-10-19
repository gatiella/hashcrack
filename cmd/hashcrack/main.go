package main

import (
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/schollz/progressbar/v3"
	"github.com/spf13/cobra"

	"github.com/gatiella/hashcrack/internal/hasher"
	"github.com/gatiella/hashcrack/internal/parser"
	"github.com/gatiella/hashcrack/internal/rules"
	"github.com/gatiella/hashcrack/internal/worker"
)

var (
	version = "1.0.0"
	
	// Global flags
	workers    int
	verbose    bool
	outputFile string
	
	// Attack flags
	hashType    string
	targetHash  string
	wordlistPath string
	rulesFile   string
	useRules    bool
	
	// Input file flags
	inputFile   string
	inputType   string
)

func main() {
	rootCmd := &cobra.Command{
		Use:   "hashcrack",
		Short: "Password cracking tool with rule support",
		Long:  `A powerful password cracking tool supporting multiple hash types, PCAP analysis, and custom transformation rules.`,
		Run:   runCrack,
	}

	// Global flags
	rootCmd.PersistentFlags().IntVarP(&workers, "workers", "w", runtime.NumCPU(), "Number of worker threads")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Verbose output")
	rootCmd.PersistentFlags().StringVarP(&outputFile, "output", "o", "", "Output file for found passwords")

	// Attack mode flags
	rootCmd.Flags().StringVarP(&hashType, "hash-type", "t", "", "Hash type (md5, sha1, sha256, sha512, bcrypt, ntlm)")
	rootCmd.Flags().StringVarP(&targetHash, "hash", "H", "", "Target hash to crack")
	rootCmd.Flags().StringVarP(&wordlistPath, "wordlist", "W", "", "Wordlist file path")
	rootCmd.Flags().StringVarP(&rulesFile, "rules", "r", "", "Rules file path")
	rootCmd.Flags().BoolVarP(&useRules, "use-rules", "R", false, "Use built-in rules")
	
	// Input file flags
	rootCmd.Flags().StringVarP(&inputFile, "input", "i", "", "Input file (PCAP, hashcat format, shadow file)")
	rootCmd.Flags().StringVarP(&inputType, "input-type", "I", "", "Input file type (pcap, hashcat, shadow)")

	// Subcommands
	rootCmd.AddCommand(newBenchmarkCmd())
	rootCmd.AddCommand(newAnalyzeCmd())
	rootCmd.AddCommand(newRulesCmd())
	rootCmd.AddCommand(newVersionCmd())

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runCrack(cmd *cobra.Command, args []string) {
	printBanner()
	
	// Validate inputs
	if targetHash == "" && inputFile == "" {
		fmt.Fprintln(os.Stderr, "Error: Either --hash or --input must be specified")
		os.Exit(1)
	}
	
	if wordlistPath == "" {
		fmt.Fprintln(os.Stderr, "Error: --wordlist is required")
		os.Exit(1)
	}
	
	// Handle input file
	if inputFile != "" {
		handleInputFile()
		return
	}
	
	// Handle single hash
	handleSingleHash()
}

func handleSingleHash() {
	// Detect or validate hash type
	var hType hasher.HashType
	if hashType != "" {
		hType = hasher.HashType(strings.ToLower(hashType))
	} else {
		detected, err := hasher.DetectHashType(targetHash)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: Could not detect hash type: %v\n", err)
			fmt.Fprintln(os.Stderr, "Please specify hash type with --hash-type")
			os.Exit(1)
		}
		hType = detected
		fmt.Printf("[*] Detected hash type: %s\n", hType)
	}
	
	// Create cracker
	config := worker.CrackerConfig{
		HashType:   hType,
		TargetHash: targetHash,
		Workers:    workers,
		QueueSize:  workers * 100,
		UseRules:   useRules,
		RulesFile:  rulesFile,
		Verbose:    verbose,
	}
	
	cracker, err := worker.NewCracker(config)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating cracker: %v\n", err)
		os.Exit(1)
	}
	
	// Start cracker
	cracker.Start()
	defer cracker.Stop()
	
	// Handle Ctrl+C
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	
	go func() {
		<-sigChan
		fmt.Println("\n[!] Interrupt received, stopping...")
		cracker.Cancel()
		os.Exit(0)
	}()
	
	// Start progress monitoring
	go monitorProgress(cracker)
	
	// Start cracking
	fmt.Printf("[*] Starting attack on hash: %s\n", targetHash[:16]+"...")
	fmt.Printf("[*] Workers: %d\n", workers)
	fmt.Printf("[*] Wordlist: %s\n", wordlistPath)
	if useRules || rulesFile != "" {
		fmt.Println("[*] Rules: Enabled")
	}
	fmt.Println()
	
	startTime := time.Now()
	
	// Process results
	done := make(chan bool)
	go func() {
		for result := range cracker.Results() {
			if result.Found {
				elapsed := time.Since(startTime)
				fmt.Printf("\n\n[+] PASSWORD FOUND!\n")
				fmt.Printf("[+] Hash: %s\n", targetHash)
				fmt.Printf("[+] Password: %s\n", result.Job.Password)
				fmt.Printf("[+] Time: %s\n", elapsed.Round(time.Second))
				
				// Save to output file
				if outputFile != "" {
					saveResult(targetHash, result.Job.Password)
				}
				
				cracker.Cancel()
				done <- true
				return
			}
		}
		done <- false
	}()
	
	// Start attack
	if err := cracker.CrackWithWordlist(wordlistPath); err != nil {
		fmt.Fprintf(os.Stderr, "Error during attack: %v\n", err)
	}
	
	// Wait for completion
	found := <-done
	
	if !found {
		fmt.Println("\n\n[-] Password not found")
		fmt.Printf("[-] Tested: %d passwords\n", cracker.Stats().Processed)
	}
}

func handleInputFile() {
	// Detect input type if not specified
	if inputType == "" {
		detected, err := parser.DetectFileType(inputFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: Could not detect input file type: %v\n", err)
			fmt.Fprintln(os.Stderr, "Please specify input type with --input-type")
			os.Exit(1)
		}
		inputType = detected
	}
	
	fmt.Printf("[*] Parsing input file: %s (type: %s)\n", inputFile, inputType)
	
	// Create parser
	p, err := parser.Factory(inputType)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating parser: %v\n", err)
		os.Exit(1)
	}
	
	// Parse file
	credentials, err := p.Parse(inputFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing file: %v\n", err)
		os.Exit(1)
	}
	
	fmt.Printf("[*] Found %d credentials\n\n", len(credentials))
	
	// Process each credential
	for i, cred := range credentials {
		fmt.Printf("[*] Processing credential %d/%d\n", i+1, len(credentials))
		if cred.Username != "" {
			fmt.Printf("    Username: %s\n", cred.Username)
		}
		if cred.Hash != "" {
			fmt.Printf("    Hash: %s\n", cred.Hash[:min(len(cred.Hash), 32)]+"...")
			
			// Crack this hash
			targetHash = cred.Hash
			hashType = string(cred.HashType)
			handleSingleHash()
		}
	}
}

func monitorProgress(cracker *worker.Cracker) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	
	bar := progressbar.NewOptions(-1,
		progressbar.OptionSetDescription("Cracking"),
		progressbar.OptionShowCount(),
		progressbar.OptionShowIts(),
		progressbar.OptionSetItsString("pwd/s"),
		progressbar.OptionThrottle(100*time.Millisecond),
		progressbar.OptionSpinnerType(14),
	)
	
	for range ticker.C {
		if cracker.IsFound() {
			bar.Finish()
			return
		}
		
		stats := cracker.Stats()
		bar.Set64(stats.Processed)
		bar.Describe(fmt.Sprintf("Cracking [%.2f pwd/s]", stats.Rate))
	}
}

func saveResult(hash, password string) {
	f, err := os.OpenFile(outputFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error saving result: %v\n", err)
		return
	}
	defer f.Close()
	
	line := fmt.Sprintf("%s:%s\n", hash, password)
	if _, err := f.WriteString(line); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing result: %v\n", err)
	}
}

func printBanner() {
	banner := `
 _   _           _      ____                _    
| | | | __ _ ___| |__  / ___|_ __ __ _  ___| | __
| |_| |/ _' / __| '_ \| |   | '__/ _' |/ __| |/ /
|  _  | (_| \__ \ | | | |___| | | (_| | (__|   < 
|_| |_|\__,_|___/_| |_|\____|_|  \__,_|\___|_|\_\
                                                   
    Password Cracking Tool v%s
    github.com/gatiella/hashcrack
`
	fmt.Printf(banner, version)
	fmt.Println()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Benchmark command
func newBenchmarkCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "benchmark",
		Short: "Benchmark hash cracking speed",
		Run:   runBenchmark,
	}
	
	cmd.Flags().StringVarP(&hashType, "hash-type", "t", "md5", "Hash type to benchmark")
	cmd.Flags().IntVarP(&workers, "workers", "w", runtime.NumCPU(), "Number of workers")
	
	return cmd
}

func runBenchmark(cmd *cobra.Command, args []string) {
	fmt.Printf("Running benchmark for %s with %d workers...\n\n", hashType, workers)
	
	hType := hasher.HashType(strings.ToLower(hashType))
	h, err := hasher.Factory(hType)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	
	// Generate test hash
	testPassword := "password123"
	testHash, _ := h.Hash(testPassword)
	
	// Create cracker
	config := worker.CrackerConfig{
		HashType:   hType,
		TargetHash: testHash,
		Workers:    workers,
		QueueSize:  workers * 100,
		UseRules:   false,
		Verbose:    false,
	}
	
	cracker, _ := worker.NewCracker(config)
	cracker.Start()
	defer cracker.Stop()
	
	// Generate test passwords
	testWords := []string{"password", "test", "admin", "root", "user"}
	for i := 0; i < 100; i++ {
		testWords = append(testWords, fmt.Sprintf("test%d", i))
	}
	
	startTime := time.Now()
	cracker.CrackWithWords(testWords)
	
	time.Sleep(5 * time.Second)
	
	stats := cracker.Stats()
	elapsed := time.Since(startTime)
	
	fmt.Printf("Results:\n")
	fmt.Printf("  Hash Type: %s\n", hashType)
	fmt.Printf("  Workers: %d\n", workers)
	fmt.Printf("  Time: %s\n", elapsed.Round(time.Second))
	fmt.Printf("  Tested: %d passwords\n", stats.Processed)
	fmt.Printf("  Speed: %.2f H/s\n", stats.Rate)
	fmt.Printf("  Speed per worker: %.2f H/s\n", stats.Rate/float64(workers))
}

// Analyze command
func newAnalyzeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "analyze [file]",
		Short: "Analyze input file (PCAP, hash file, etc.)",
		Args:  cobra.ExactArgs(1),
		Run:   runAnalyze,
	}
	
	cmd.Flags().StringVarP(&inputType, "type", "t", "", "File type (pcap, hashcat, shadow)")
	
	return cmd
}

func runAnalyze(cmd *cobra.Command, args []string) {
	filepath := args[0]
	
	// Detect type if not specified
	if inputType == "" {
		detected, err := parser.DetectFileType(filepath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		inputType = detected
	}
	
	fmt.Printf("Analyzing file: %s (type: %s)\n\n", filepath, inputType)
	
	// Create parser
	p, err := parser.Factory(inputType)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	
	// Parse file
	credentials, err := p.Parse(filepath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	
	// Display results
	fmt.Printf("Found %d credentials:\n\n", len(credentials))
	
	for i, cred := range credentials {
		fmt.Printf("Credential #%d:\n", i+1)
		if cred.Username != "" {
			fmt.Printf("  Username: %s\n", cred.Username)
		}
		if cred.Password != "" {
			fmt.Printf("  Password: %s\n", cred.Password)
		}
		if cred.Hash != "" {
			fmt.Printf("  Hash: %s\n", cred.Hash)
			fmt.Printf("  Hash Type: %s\n", cred.HashType)
		}
		if cred.Protocol != "" {
			fmt.Printf("  Protocol: %s\n", cred.Protocol)
		}
		if cred.Source != "" {
			fmt.Printf("  Source: %s\n", cred.Source)
		}
		fmt.Println()
	}
}

// Rules command
func newRulesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "Manage and test transformation rules",
	}
	
	cmd.AddCommand(newRulesListCmd())
	cmd.AddCommand(newRulesTestCmd())
	
	return cmd
}

func newRulesListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List available built-in rules",
		Run:   runRulesList,
	}
}

func runRulesList(cmd *cobra.Command, args []string) {
	engine := rules.NewEngine()
	rulesList := engine.GetRules()
	
	fmt.Printf("Built-in rules (%d total):\n\n", len(rulesList))
	
	for i, rule := range rulesList {
		fmt.Printf("%3d. %s\n", i+1, rule)
	}
}

func newRulesTestCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "test [word]",
		Short: "Test rules on a word",
		Args:  cobra.ExactArgs(1),
		Run:   runRulesTest,
	}
	
	cmd.Flags().StringVarP(&rulesFile, "rules", "r", "", "Rules file to use")
	
	return cmd
}

func runRulesTest(cmd *cobra.Command, args []string) {
	word := args[0]
	engine := rules.NewEngine()
	
	if rulesFile != "" {
		if err := engine.LoadRulesFromFile(rulesFile); err != nil {
			fmt.Fprintf(os.Stderr, "Error loading rules: %v\n", err)
			os.Exit(1)
		}
	}
	
	fmt.Printf("Testing rules on word: %s\n\n", word)
	
	variations := engine.Apply(word)
	
	fmt.Printf("Generated %d variations:\n\n", len(variations))
	
	for i, variation := range variations {
		fmt.Printf("%3d. %s\n", i+1, variation)
	}
}

// Version command
func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("hashcrack version %s\n", version)
			fmt.Printf("Go version: %s\n", runtime.Version())
			fmt.Printf("OS/Arch: %s/%s\n", runtime.GOOS, runtime.GOARCH)
		},
	}
}