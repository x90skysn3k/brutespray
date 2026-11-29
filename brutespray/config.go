package brutespray

import (
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/pterm/pterm"
	"github.com/x90skysn3k/brutespray/v2/banner"
	"github.com/x90skysn3k/brutespray/v2/brute"
	"github.com/x90skysn3k/brutespray/v2/modules"
	"golang.org/x/term"
)

var masterServiceList = brute.Services()

var BetaServiceList = []string{"asterisk", "nntp", "oracle", "xmpp", "ldap", "ldaps", "winrm", "ftps", "smtp-vrfy", "rexec", "rlogin", "rsh", "wrapper", "http-form", "https-form", "http-template", "svn", "socks5-auth", "neo4j", "cassandra"}

var version = "2.7.10"
var NoColorMode bool

func init() {
	if version != "dev" {
		return
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		version = info.Main.Version
	}
}

// hostListFlag collects multiple -H targets
type hostListFlag []string

func (h *hostListFlag) String() string { return strings.Join(*h, ",") }
func (h *hostListFlag) Set(value string) error {
	if value == "" {
		return fmt.Errorf("empty host provided to -H")
	}
	*h = append(*h, value)
	return nil
}

// moduleParamsFlag collects multiple -m KEY:VALUE parameters
type moduleParamsFlag []string

func (m *moduleParamsFlag) String() string { return strings.Join(*m, ",") }
func (m *moduleParamsFlag) Set(value string) error {
	if !strings.Contains(value, ":") {
		return fmt.Errorf("module param must be in KEY:VALUE format, got %q", value)
	}
	*m = append(*m, value)
	return nil
}

// flagEntry describes a single flag for the custom help menu.
type flagEntry struct {
	name     string
	typeHint string
	desc     string
}

// flagGroup is a named section of flags.
type flagGroup struct {
	title   string
	entries []flagEntry
}

var helpGroups = []flagGroup{
	{
		title: "TARGET",
		entries: []flagEntry{
			{"-H", "service://host:port", "Target host (repeatable, CIDR supported)"},
			{"-f", "file", "Input file (Nmap/Nessus/Nexpose/list)"},
			{"-s", "service", "Service filter (default: all)"},
			{"-S", "", "List all supported services"},
			{"-P", "", "Print parsed hosts and exit"},
		},
	},
	{
		title: "CREDENTIALS",
		entries: []flagEntry{
			{"-u", "user", "Username or user file"},
			{"-p", "pass", "Password or password file"},
			{"-C", "user:pass", "Combo entry or combo file"},
			{"-c", "user:pass,...", "Inline credential pairs, comma-separated (e.g. admin:admin,root:toor)"},
			{"-e", "nsr", "Extra checks: n=blank, s=user-as-pass, r=reversed"},
			{"-x", "MIN:MAX:CHARSET", "Generate passwords (a=lower, A=upper, 1=digit, !=sym)"},
		},
	},
	{
		title: "PERFORMANCE",
		entries: []flagEntry{
			{"-t", "threads", "Threads per host (default: 10)"},
			{"-T", "hosts", "Concurrent hosts (default: 5)"},
			{"-w", "timeout", "Attempt timeout (default: 5s)"},
			{"-r", "retries", "Retry on connection failure (default: 3)"},
			{"-rate", "n", "Per-host rate limit, attempts/sec (fractional ok, e.g. 0.1; 0=unlimited)"},
			{"-delay", "duration", "Per-host delay between attempts (e.g. 10s); alias for -rate"},
			{"-spray", "", "Password spray mode (rotate passwords across users)"},
			{"-spray-delay", "duration", "Delay between spray rounds (default: 30m)"},
			{"-stop-on-success", "", "Stop host after first valid credential"},
		},
	},
	{
		title: "OUTPUT",
		entries: []flagEntry{
			{"-o", "dir", "Output directory (default: brutespray-output)"},
			{"-output-format", "fmt", "Output format: text or json (default: text)"},
			{"-summary", "", "Generate summary report with statistics"},
			{"-silent", "", "Suppress per-attempt logs"},
			{"-dry-run", "", "Print execution plan JSON without credential attempts"},
			{"-plan-out", "file", "Write dry-run plan JSON to file"},
			{"-log-every", "n", "Log every Nth attempt (default: 1)"},
			{"-q", "", "Suppress banner"},
			{"-nc", "", "Disable colored output"},
			{"-no-tui", "", "Disable interactive TUI"},
			{"-no-stats", "", "Disable statistics tracking"},
		},
	},
	{
		title: "NETWORK",
		entries: []flagEntry{
			{"-socks5", "proxy", "SOCKS5 proxy (socks5://user:pass@host:port)"},
			{"-proxy-list", "file", "Proxy list for rotation (one per line)"},
			{"-iface", "name", "Bind to network interface"},
		},
	},
	{
		title: "ADVANCED",
		entries: []flagEntry{
			{"-m", "KEY:VALUE", "Module parameter (repeatable)"},
			{"-d", "domain", "Domain for RDP/SMB auth"},
			{"-config", "file", "YAML config file"},
			{"-engagement", "file", "Engagement manifest YAML with scope/policy/evidence"},
			{"-require-plan-ack", "hash", "Require exact dry-run plan hash acknowledgment before execution"},
			{"-checkpoint", "file", "Checkpoint file (default: brutespray-checkpoint.json)"},
			{"-resume", "file", "Resume from checkpoint"},
			{"-allow-wrapper", "", "Allow wrapper module (executes commands)"},
			{"-no-badkeys", "", "Skip SSH bad-keys pre-pass for SSH targets"},
			{"-badkeys-only", "", "Run SSH bad-keys pre-pass only; skip password attempts"},
			{"-no-rdp-scan", "", "Skip pre-auth RDP recon (NLA fingerprint, sticky-keys probe)"},
			{"-no-confirm-hits", "", "Skip hit confirmation (do not re-check hits with a random password)"},
			{"-skip-policy", "policy", "Stop trying unreachable hosts: auto (spray mode only), off, conservative (5 failures), aggressive (3)"},
			{"-max-conn-fails", "n", "Failures per host before it is skipped; counter resets on a valid credential (0 = policy default)"},
			{"-schedule", "auto|host-major|spray|pairwise|round-robin", "Credential queue order; round-robin interleaves one credential per host across concurrently active hosts (needs -T >= 2; add -t 1 for deterministic per-host order)"},
			{"-debug-audit", "", "Write redacted per-attempt diagnostics to JSONL"},
			{"-debug-file", "file", "Debug audit JSONL path (default: brutespray-debug.jsonl)"},
			{"-route-diagnostics", "", "Print selected local route/source address per target"},
			{"-module-help", "service|all", "Print module defaults and accepted module params"},
		},
	},
}

var helpExamples = []string{
	"brutespray -H ssh://10.0.0.1:22 -u admin -p passwords.txt",
	"brutespray -f scan.gnmap -s ssh,ftp -t 5 -T 3",
	"brutespray -H rdp://10.0.0.0/24:3389 -C creds.txt -spray",
}

// customUsage prints a grouped, formatted help menu.
// It checks os.Args for -nc since NoColorMode isn't set yet when flag.Usage fires.
func customUsage() {
	nc := false
	for _, a := range os.Args {
		if a == "-nc" || a == "--nc" {
			nc = true
			break
		}
	}

	printSection := func(title string) {
		if nc {
			fmt.Fprintf(os.Stderr, "\n%s:\n", title)
		} else {
			fmt.Fprintf(os.Stderr, "\n %s\n", pterm.NewStyle(pterm.FgCyan, pterm.Bold).Sprint(title+":"))
		}
	}

	// Header
	fmt.Fprintln(os.Stderr, "Usage: brutespray [options]")

	// Flag groups
	for _, g := range helpGroups {
		printSection(g.title)
		for _, e := range g.entries {
			label := e.name
			if e.typeHint != "" {
				label += " " + e.typeHint
			}
			if nc {
				fmt.Fprintf(os.Stderr, "  %-28s %s\n", label, e.desc)
			} else {
				fmt.Fprintf(os.Stderr, "  %s %s\n",
					pterm.FgGreen.Sprintf("%-28s", label),
					e.desc)
			}
		}
	}

	// Examples
	printSection("EXAMPLES")
	for _, ex := range helpExamples {
		if nc {
			fmt.Fprintf(os.Stderr, "  %s\n", ex)
		} else {
			fmt.Fprintf(os.Stderr, "  %s\n", pterm.FgYellow.Sprint(ex))
		}
	}
	fmt.Fprintln(os.Stderr)
}

// Config holds all parsed configuration for a brutespray run
type Config struct {
	User              string
	Password          string
	Combo             string
	Creds             string
	Output            string
	Summary           bool
	NoStats           bool
	Silent            bool
	LogEvery          int
	Threads           int
	HostParallelism   int
	SocksProxy        string
	ProxyList         string
	NetInterface      string
	ServiceType       string
	File              string
	HostArgs          hostListFlag
	Quiet             bool
	Timeout           time.Duration
	Retry             int
	PrintHosts        bool
	Domain            string
	NoColor           bool
	StopOnSuccess     bool
	RateLimit         float64
	SprayMode         bool
	SprayDelay        time.Duration
	ResumeFile        string
	CheckpointFile    string
	ConfigFile        string
	TUI               bool
	Hosts             []modules.Host
	SupportedServices []string
	TotalCombinations int
	ModuleParams      map[string]string
	UseUsernameAsPass bool
	UseReversedPass   bool
	AllowWrapper      bool
	BadKeysOnly       bool
	NoBadKeys         bool
	NoRDPScan         bool
	NoConfirmHits     bool
	PasswordGenSpec   string
	PasswordGen       *modules.PasswordGenerator
	OutputFormat      string
	SkipPolicy        string
	MaxConnFails      int
	ScheduleMode      string
	DebugAudit        bool
	DebugFile         string
	RouteDiagnostics  bool
	ModuleHelp        string
	DryRun            bool
	PlanOut           string
	RequirePlanAck    string
	EngagementFile    string
}

// Validate checks for mutually exclusive flags, contradictory options,
// and unknown service names. It is called after ParseConfig populates the
// Config struct.
func (cfg *Config) Validate() error {
	// Mutually exclusive flags
	if cfg.User != "" && cfg.Combo != "" {
		return fmt.Errorf("-u and -C are mutually exclusive")
	}
	if cfg.NoBadKeys && cfg.BadKeysOnly {
		return fmt.Errorf("--no-badkeys and --badkeys-only are mutually exclusive")
	}

	// Contradictory flags (warn, don't error)
	if cfg.SprayMode && cfg.StopOnSuccess {
		fmt.Fprintf(os.Stderr, "Warning: --spray with --stop-on-success may produce incomplete spray rounds\n")
	}
	switch cfg.SkipPolicy {
	case "", "auto", "off", "conservative", "aggressive":
	default:
		return fmt.Errorf("invalid --skip-policy %q (valid: auto, off, conservative, aggressive)", cfg.SkipPolicy)
	}
	if cfg.MaxConnFails < 0 {
		return fmt.Errorf("--max-conn-fails must be >= 0")
	}
	switch cfg.ScheduleMode {
	case "", "auto", "host-major", "spray", "pairwise", "round-robin":
	default:
		return fmt.Errorf("invalid --schedule %q (valid: auto, host-major, spray, pairwise, round-robin)", cfg.ScheduleMode)
	}
	// Validate service types exist when user specified specific services
	if cfg.ServiceType != "all" {
		for _, s := range cfg.SupportedServices {
			if !brute.IsRegistered(s) {
				return fmt.Errorf("unknown service %q (use -S to list available services)", s)
			}
		}
	}

	return nil
}

// dedupeHosts collapses exact duplicate targets (same Service, Host, Port)
// while preserving first-seen order. Same host:port with different services
// stays distinct.
func dedupeHosts(hosts []modules.Host) []modules.Host {
	seen := make(map[modules.Host]struct{}, len(hosts))
	out := make([]modules.Host, 0, len(hosts))
	for _, h := range hosts {
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	return out
}

// ParseConfig parses CLI flags, loads config file, and validates inputs.
// It handles --list-services and usage output, exiting if appropriate.
func ParseConfig() *Config {
	cfg := &Config{}

	user := flag.String("u", "", "Username or user list to bruteforce For SMBNT and RDP, use domain\\username format (e.g., CORP\\jdoe)")
	password := flag.String("p", "", "Password or password file to use for bruteforce")
	combo := flag.String("C", "", "Specify a combo wordlist deiminated by ':', example: user1:password")
	output := flag.String("o", "brutespray-output", "Directory containing successful attempts")
	summary := flag.Bool("summary", false, "Generate comprehensive summary report with statistics")
	noStats := flag.Bool("no-stats", false, "Disable statistics tracking for better performance")
	silent := flag.Bool("silent", false, "Suppress per-attempt console logs (still records successes and summary)")
	logEvery := flag.Int("log-every", 1, "Print every N attempts when not in silent mode (>=1)")
	threads := flag.Int("t", 10, "Number of threads per host (also acts as max threads per host)")
	hostParallelism := flag.Int("T", 5, "Number of hosts to bruteforce at the same time")
	socksProxy := flag.String("socks5", "", "Socks5 proxy to use for bruteforce (supports socks5://user:pass@host:port or host:port)")
	netInterface := flag.String("iface", "", "Specific network interface to use for bruteforce traffic (defaults to active interface)")
	serviceType := flag.String("s", "all", "Service type: ssh, ftp, smtp, etc; Default all")
	listServices := flag.Bool("S", false, "List all supported services")
	file := flag.String("f", "", "File to parse; Supported: Nmap, Nessus, Nexpose, Lists, etc")
	flag.Var(&cfg.HostArgs, "H", "Target in the format service://host:port, CIDR ranges supported; can be specified multiple times")
	quiet := flag.Bool("q", false, "Suppress the banner")
	timeout := flag.Duration("w", 5*time.Second, "Set timeout delay of bruteforce attempts")
	_ = flag.Bool("insecure", false, "Deprecated: TLS certificate verification is always disabled for bruteforce")
	retry := flag.Int("r", 3, "Amount of times to retry after receiving connection failed")
	printhosts := flag.Bool("P", false, "Print found hosts parsed from provided host and file arguments")
	domain := flag.String("d", "", "Domain to use for RDP authentication (optional)")
	noColor := flag.Bool("nc", false, "Disable colored output")
	stopOnSuccess := flag.Bool("stop-on-success", false, "Stop testing a host after finding valid credentials")
	noBadKeys := flag.Bool("no-badkeys", false, "Skip SSH bad-keys pre-pass for SSH targets")
	badKeysOnly := flag.Bool("badkeys-only", false, "Run SSH bad-keys pre-pass only; skip password attempts")
	noRDPScan := flag.Bool("no-rdp-scan", false, "Skip pre-auth RDP recon (NLA fingerprint, sticky-keys probe)")
	noConfirmHits := flag.Bool("no-confirm-hits", false, "Skip hit confirmation: do not re-check apparent hits with a random password")
	rateLimit := flag.Float64("rate", 0, "Per-host rate limit in attempts/second; fractional values supported (e.g. 0.1 = 1 attempt every 10s; 0 = unlimited)")
	attemptDelay := flag.Duration("delay", 0, "Per-host delay between attempts (e.g. 10s); alias for -rate, mutually exclusive")
	sprayMode := flag.Bool("spray", false, "Spray mode: try each password across all users before next password (avoids lockouts)")
	sprayDelay := flag.Duration("spray-delay", 30*time.Minute, "Delay between password rounds in spray mode")
	resumeFile := flag.String("resume", "", "Resume from a checkpoint file (saved automatically on interrupt)")
	checkpointFile := flag.String("checkpoint", "brutespray-checkpoint.json", "Checkpoint file path for resume capability")
	configFile := flag.String("config", "", "YAML config file (CLI flags override config values)")
	noTUI := flag.Bool("no-tui", false, "Disable interactive terminal UI, use legacy output mode")
	var moduleParamsArgs moduleParamsFlag
	flag.Var(&moduleParamsArgs, "m", "Module-specific parameter in KEY:VALUE format (repeatable). Example: -m auth:NTLM -m dir:/admin")
	extraCreds := flag.String("e", "", "Extra password checks: n=blank password, s=password=username, r=reversed username, combine: nsr")
	inlineCreds := flag.String("creds", "", "Inline credential pairs, comma-separated: user:pass,user2:pass2")
	flag.StringVar(inlineCreds, "c", "", "Alias for --creds")
	allowWrapper := flag.Bool("allow-wrapper", false, "Allow the wrapper module to execute arbitrary commands (required for security)")
	passwordGen := flag.String("x", "", "Generate passwords: MIN:MAX:CHARSET (a=lower, A=upper, 1=digits, !=symbols). Example: -x 4:4:1")
	outputFormat := flag.String("output-format", "text", "Output format: text (default) or json (JSONL per-attempt)")
	proxyList := flag.String("proxy-list", "", "File containing proxy list (one socks5://host:port per line) for rotation")
	skipPolicy := flag.String("skip-policy", "auto", "Stop trying unreachable hosts: auto (spray mode only), off, conservative (5 failures), aggressive (3)")
	maxConnFails := flag.Int("max-conn-fails", 0, "Connection failures per host before it is skipped; counter resets on a valid credential (0 = policy default)")
	scheduleMode := flag.String("schedule", "auto", "Credential queue schedule: auto, host-major, spray, pairwise, round-robin (round-robin interleaves one credential per host across concurrently active hosts; needs -T >= 2 to observe, add -t 1 for per-host deterministic order)")
	debugAudit := flag.Bool("debug-audit", false, "Write redacted per-attempt diagnostics to JSONL")
	debugFile := flag.String("debug-file", "", "Debug audit JSONL path (default: brutespray-debug.jsonl)")
	routeDiagnostics := flag.Bool("route-diagnostics", false, "Print selected local route/source address per target")
	moduleHelp := flag.String("module-help", "", "Print module defaults and accepted module params for a service or all")
	dryRun := flag.Bool("dry-run", false, "Resolve targets and credentials into an execution plan without attempting logins")
	planOut := flag.String("plan-out", "", "Write dry-run execution plan JSON to this file")
	requirePlanAck := flag.String("require-plan-ack", "", "Require acknowledgment of the exact plan hash before execution")
	engagementFile := flag.String("engagement", "", "Engagement manifest YAML with scope, policy, and evidence defaults")

	flag.Usage = customUsage

	flag.Parse()

	// Load config file and apply defaults (CLI flags override)
	if *configFile != "" {
		fileCfg, err := modules.LoadConfig(*configFile)
		if err != nil {
			fmt.Printf("Error loading config: %v\n", err)
			os.Exit(1)
		}
		// Track which flags were explicitly set on CLI
		setFlags := make(map[string]bool)
		flag.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

		// Apply config values only for flags not explicitly set
		if !setFlags["u"] && fileCfg.User != "" {
			*user = fileCfg.User
		}
		if !setFlags["p"] && fileCfg.Password != "" {
			*password = fileCfg.Password
		}
		if !setFlags["C"] && fileCfg.Combo != "" {
			*combo = fileCfg.Combo
		}
		if !setFlags["o"] && fileCfg.Output != "" {
			*output = fileCfg.Output
		}
		if !setFlags["t"] && fileCfg.Threads > 0 {
			*threads = fileCfg.Threads
		}
		if !setFlags["T"] && fileCfg.HostParallelism > 0 {
			*hostParallelism = fileCfg.HostParallelism
		}
		if !setFlags["w"] && fileCfg.Timeout > 0 {
			*timeout = fileCfg.Timeout
		}
		if !setFlags["r"] && fileCfg.Retry > 0 {
			*retry = fileCfg.Retry
		}
		if !setFlags["s"] && fileCfg.Service != "" {
			*serviceType = fileCfg.Service
		}
		if !setFlags["socks5"] && fileCfg.Socks5 != "" {
			*socksProxy = fileCfg.Socks5
		}
		if !setFlags["iface"] && fileCfg.Interface != "" {
			*netInterface = fileCfg.Interface
		}
		if !setFlags["d"] && fileCfg.Domain != "" {
			*domain = fileCfg.Domain
		}
		if !setFlags["rate"] && fileCfg.RateLimit > 0 {
			*rateLimit = fileCfg.RateLimit
		}
		if !setFlags["stop-on-success"] && fileCfg.StopOnSuccess {
			*stopOnSuccess = true
		}
		if !setFlags["silent"] && fileCfg.Silent {
			*silent = true
		}
		if !setFlags["log-every"] && fileCfg.LogEvery > 0 {
			*logEvery = fileCfg.LogEvery
		}
		if !setFlags["summary"] && fileCfg.Summary {
			*summary = true
		}
		if !setFlags["nc"] && fileCfg.NoColor {
			*noColor = true
		}
		if !setFlags["spray"] && fileCfg.Spray {
			*sprayMode = true
		}
		if !setFlags["spray-delay"] && fileCfg.SprayDelay > 0 {
			*sprayDelay = fileCfg.SprayDelay
		}
		if !setFlags["skip-policy"] && fileCfg.SkipPolicy != "" {
			*skipPolicy = fileCfg.SkipPolicy
		}
		if !setFlags["max-conn-fails"] && fileCfg.MaxConnFails > 0 {
			*maxConnFails = fileCfg.MaxConnFails
		}
		if !setFlags["schedule"] && fileCfg.Schedule != "" {
			*scheduleMode = fileCfg.Schedule
		}
		if !setFlags["debug-audit"] && fileCfg.DebugAudit {
			*debugAudit = true
		}
		if !setFlags["debug-file"] && fileCfg.DebugFile != "" {
			*debugFile = fileCfg.DebugFile
		}
		if !setFlags["module-help"] && fileCfg.ModuleHelp != "" {
			*moduleHelp = fileCfg.ModuleHelp
		}
		if !setFlags["route-diagnostics"] && fileCfg.RouteDiagnostics {
			*routeDiagnostics = true
		}
		if !setFlags["f"] && fileCfg.File != "" {
			*file = fileCfg.File
		}
		// Load module params from config if not set via CLI
		if len(moduleParamsArgs) == 0 && len(fileCfg.ModuleParams) > 0 {
			for k, v := range fileCfg.ModuleParams {
				moduleParamsArgs = append(moduleParamsArgs, k+":"+v)
			}
		}
		if !setFlags["e"] && fileCfg.ExtraCreds != "" {
			*extraCreds = fileCfg.ExtraCreds
		}
		if len(fileCfg.Hosts) > 0 && len(cfg.HostArgs) == 0 {
			for _, h := range fileCfg.Hosts {
				cfg.HostArgs = append(cfg.HostArgs, h)
			}
		}
	}

	// Assign parsed values to config
	cfg.User = *user
	cfg.Password = *password
	cfg.Combo = *combo
	cfg.Creds = *inlineCreds
	cfg.Output = *output
	cfg.Summary = *summary
	cfg.NoStats = *noStats
	cfg.Silent = *silent
	cfg.LogEvery = *logEvery
	cfg.Threads = *threads
	cfg.HostParallelism = *hostParallelism
	cfg.SocksProxy = *socksProxy
	cfg.NetInterface = *netInterface
	cfg.ServiceType = *serviceType
	cfg.File = *file
	cfg.Quiet = *quiet
	cfg.Timeout = *timeout
	cfg.Retry = *retry
	cfg.PrintHosts = *printhosts
	cfg.Domain = *domain
	cfg.NoColor = *noColor
	cfg.StopOnSuccess = *stopOnSuccess
	cfg.NoBadKeys = *noBadKeys
	cfg.BadKeysOnly = *badKeysOnly
	cfg.NoRDPScan = *noRDPScan
	cfg.NoConfirmHits = *noConfirmHits
	cfg.RateLimit = *rateLimit
	if *attemptDelay > 0 {
		if cfg.RateLimit > 0 {
			fmt.Fprintln(os.Stderr, "Error: -delay and -rate are mutually exclusive")
			os.Exit(2)
		}
		cfg.RateLimit = 1.0 / attemptDelay.Seconds()
	}
	cfg.SprayMode = *sprayMode
	cfg.SprayDelay = *sprayDelay
	cfg.ScheduleMode = *scheduleMode
	cfg.DebugAudit = *debugAudit
	cfg.DebugFile = *debugFile
	cfg.RouteDiagnostics = *routeDiagnostics
	cfg.ModuleHelp = *moduleHelp
	cfg.DryRun = *dryRun
	cfg.PlanOut = *planOut
	cfg.RequirePlanAck = *requirePlanAck
	cfg.EngagementFile = *engagementFile
	// If user passed the .jsonl session log, resolve to the .json checkpoint
	resume := *resumeFile
	if r, ok := strings.CutSuffix(resume, ".jsonl"); ok {
		resume = r + ".json"
	}
	cfg.ResumeFile = resume
	cfg.CheckpointFile = *checkpointFile
	cfg.ConfigFile = *configFile
	cfg.AllowWrapper = *allowWrapper
	cfg.PasswordGenSpec = *passwordGen
	cfg.OutputFormat = *outputFormat
	cfg.ProxyList = *proxyList
	cfg.SkipPolicy = *skipPolicy
	cfg.MaxConnFails = *maxConnFails
	// TUI is default for interactive terminals; --no-tui, --nc, JSON output, or route diagnostics disables it.
	cfg.TUI = !*noTUI && !cfg.NoColor && cfg.OutputFormat != "json" && !cfg.RouteDiagnostics && term.IsTerminal(int(os.Stdout.Fd()))

	// Parse module parameters from -m flags
	cfg.ModuleParams = make(map[string]string)
	for _, mp := range moduleParamsArgs {
		parts := strings.SplitN(mp, ":", 2)
		cfg.ModuleParams[parts[0]] = parts[1]
	}

	// Parse -e flag for extra credential checks
	if *extraCreds != "" {
		e := strings.ToLower(*extraCreds)
		if strings.Contains(e, "s") {
			cfg.UseUsernameAsPass = true
		}
		if strings.Contains(e, "n") {
			modules.UseEmptyPassword = true
		}
		if strings.Contains(e, "r") {
			cfg.UseReversedPass = true
		}
	}

	// Parse -x password generation spec
	if cfg.PasswordGenSpec != "" {
		gen, err := modules.ParsePasswordGenerator(cfg.PasswordGenSpec)
		if err != nil {
			fmt.Printf("Error parsing -x flag: %v\n", err)
			os.Exit(2)
		}
		cfg.PasswordGen = gen
	}

	// Apply global settings
	NoColorMode = cfg.NoColor
	modules.NoColorMode = cfg.NoColor
	modules.Silent = cfg.Silent
	if cfg.LogEvery < 1 {
		cfg.LogEvery = 1
	}
	modules.LogEvery = int64(cfg.LogEvery)

	// If -p was provided explicitly and is empty (length zero), instruct
	// modules to use a single blank password instead of default wordlist.
	{
		providedPassword := false
		flag.Visit(func(f *flag.Flag) {
			if f.Name == "p" {
				providedPassword = true
			}
		})
		if providedPassword && cfg.Password == "" {
			modules.UseEmptyPassword = true
		}
	}

	banner.Banner(version, cfg.Quiet, NoColorMode)

	getSupportedServices := func(serviceType string) []string {
		if serviceType != "all" {
			supportedServices := strings.Split(serviceType, ",")
			for i := range supportedServices {
				supportedServices[i] = strings.TrimSpace(supportedServices[i])
			}
			return supportedServices
		}
		return masterServiceList
	}

	if cfg.ModuleHelp != "" {
		out, err := formatModuleHelp(cfg.ModuleHelp)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		fmt.Print(out)
		os.Exit(0)
	}

	if *listServices {
		if NoColorMode {
			fmt.Println("Supported services:", strings.Join(getSupportedServices(cfg.ServiceType), ", "))
		} else {
			pterm.DefaultSection.Println("Supported services:", strings.Join(getSupportedServices(cfg.ServiceType), ", "))
		}
		os.Exit(0)
	} else {
		if flag.NFlag() == 0 {
			flag.Usage()
			if NoColorMode {
				fmt.Println("Supported services:", strings.Join(getSupportedServices(cfg.ServiceType), ", "))
			} else {
				pterm.DefaultSection.Println("Supported services:", strings.Join(getSupportedServices(cfg.ServiceType), ", "))
			}
			os.Exit(2)
		}
	}

	// Piped stdin counts as a target source (Execute ingests it via
	// modules.ParseStream); only exit with usage when no source at all is
	// present, i.e. stdin is an interactive terminal.
	if len(cfg.HostArgs) == 0 && cfg.File == "" && term.IsTerminal(int(os.Stdin.Fd())) {
		flag.Usage()
		os.Exit(2)
	}

	// Parse hosts from file
	var hosts map[modules.Host]int
	if cfg.File != "" {
		if !modules.IsFile(cfg.File) {
			fmt.Fprintln(os.Stderr, "Invalid -f path: file does not exist or is not accessible:", cfg.File)
			os.Exit(2)
		}
		var err error
		hosts, err = modules.ParseFile(cfg.File)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Failed to parse input file:", err)
			os.Exit(1)
		}
	}

	for h := range hosts {
		cfg.Hosts = append(cfg.Hosts, h)
	}

	// Parse all -H hosts
	if len(cfg.HostArgs) > 0 {
		var hostObj modules.Host
		for _, hostArg := range cfg.HostArgs {
			parsed, err := hostObj.Parse(hostArg)
			if err != nil {
				fmt.Println("Error parsing host:", err)
				os.Exit(1)
			}
			cfg.Hosts = append(cfg.Hosts, parsed...)
		}
	}

	// Issue #378: duplicate targets (same service://host:port from repeated
	// -H args, overlapping -f/-H inputs, or a scanner file listing the same
	// host twice) each launched their own ProcessHost goroutine against the
	// same HostWorkerPool, racing on its jobQueue (double close) and running
	// every credential twice. Collapse exact duplicates up front; the
	// per-target claim in ProcessHost guards the rest.
	cfg.Hosts = dedupeHosts(cfg.Hosts)

	cfg.SupportedServices = getSupportedServices(cfg.ServiceType)

	// Calculate total combinations
	for _, service := range cfg.SupportedServices {
		for _, h := range cfg.Hosts {
			if h.Service == service {
				for _, beta := range BetaServiceList {
					if beta == h.Service {
						modules.PrintWarningBeta(h.Service)
					}
				}
				if cfg.Combo != "" {
					users, _ := modules.GetUsersAndPasswordsCombo(&h, cfg.Combo, version)
					cfg.TotalCombinations += len(users)
				} else {
					cfg.TotalCombinations += len(ParseInlineCreds(cfg.Creds))
					if modules.IsSingleSecretService(service, cfg.ModuleParams) {
						_, passwords, err := modules.GetUsersAndPasswords(&h, cfg.User, cfg.Password, version)
						if err != nil {
							fmt.Printf("Error loading wordlist for %s: %v\n", service, err)
							continue
						}
						passCount := len(passwords)
						if cfg.PasswordGen != nil {
							passCount = cfg.PasswordGen.Count()
						}
						cfg.TotalCombinations += passCount
					} else {
						users, passwords, err := modules.GetUsersAndPasswords(&h, cfg.User, cfg.Password, version)
						if err != nil {
							fmt.Printf("Error loading wordlist for %s: %v\n", service, err)
							continue
						}
						passCount := len(passwords)
						if cfg.PasswordGen != nil {
							passCount = cfg.PasswordGen.Count()
						}
						combos := len(users) * passCount
						// Add extra creds: -e s (username as pass) and -e r (reversed)
						if cfg.UseUsernameAsPass {
							combos += len(users)
						}
						if cfg.UseReversedPass {
							combos += len(users)
						}
						cfg.TotalCombinations += combos
					}
				}
			}
		}
	}

	if err := cfg.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(2)
	}

	// Validate threads per host (no upper limit)
	if cfg.Threads < 1 {
		cfg.Threads = 1
	}

	// Optimize host parallelism
	totalHosts := len(cfg.Hosts)
	if cfg.HostParallelism > totalHosts {
		cfg.HostParallelism = totalHosts
	}
	if cfg.HostParallelism < 1 {
		cfg.HostParallelism = 1
	}

	return cfg
}
