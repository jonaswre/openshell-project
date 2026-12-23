//! Command line: Docker sbx's command tree, plus osbx extras (GPUs, gateway,
//! image, sync).

use crate::out::FmtArgs;
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "osbx",
    version,
    about = "Manage AI coding agent sandboxes (a Docker sbx replacement on NVIDIA OpenShell, with GPUs).",
    long_about = "Docker Sandboxes (sbx) compatible CLI on NVIDIA OpenShell. sbx's local commands, flags \
and output formats work the same way, and sandboxes can also use the host's NVIDIA GPUs (--gpus). \
Docker Cloud features (--cloud, attach, move, schedule, ttl, volume) are not available.\n\n\
Run without a command to launch interactive mode, or pass a command for CLI usage.",
    after_help = "Quick start:\n  osbx daemon start          # local OpenShell gateway (Docker)\n  osbx image build           # CUDA image with the sbx agents\n  osbx secret set anthropic  # store a credential (never enters the sandbox)\n  osbx run claude            # agent in a sandbox with every local GPU"
)]
pub struct Cli {
    /// Dispatch to Docker Cloud Sandboxes (not available in osbx)
    #[arg(long, global = true)]
    pub cloud: bool,
    /// Enable debug logging (prints every openshell command)
    #[arg(short = 'D', long, global = true, env = "OSBX_DEBUG")]
    pub debug: bool,
    /// Never prompt; commands that need an answer fail with the command to run instead
    #[arg(long = "no-input", global = true)]
    pub no_input: bool,
    /// openshell binary to use
    #[arg(long, global = true, env = "OSBX_OPENSHELL", default_value = "openshell", hide = true)]
    pub openshell: String,
    /// OpenShell gateway name (default: the active gateway)
    #[arg(long, global = true, env = "OSBX_GATEWAY", hide = true)]
    pub gateway: Option<String>,
    /// Print state-changing commands instead of running them
    #[arg(id = "osbx_dry_run", long = "osbx-dry-run", global = true, env = "OSBX_DRY_RUN", hide = true)]
    pub dry_run: bool,
    #[command(subcommand)]
    pub cmd: Option<Cmd>,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Attach to a cloud sandbox (cloud only)
    Attach(Raw),
    /// Generate the autocompletion script for the specified shell
    Completion {
        #[arg(value_enum)]
        shell: CompletionShell,
    },
    /// Copy files or directories between a sandbox and the host
    Cp {
        src: String,
        dst: String,
        /// Follow symbolic links in the source path
        #[arg(short = 'L', long)]
        follow_link: bool,
    },
    /// Create a sandbox for an agent
    Create(CreateArgs),
    /// Manage the sandbox daemon (the OpenShell gateway)
    Daemon {
        #[command(subcommand)]
        cmd: DaemonCmd,
    },
    /// Show runtime disk usage
    Df {
        #[command(flatten)]
        fmt: FmtArgs,
        /// Show individual images, containers, and volumes
        #[arg(short, long)]
        verbose: bool,
    },
    /// Diagnose common issues with your installation
    #[command(alias = "doctor")]
    Diagnose {
        /// Output format: table, json, yaml or github-issue
        #[arg(long)]
        format: Option<String>,
        /// Output in JSON format
        #[arg(long)]
        json: bool,
        /// Save a diagnostics bundle
        #[arg(long)]
        upload: bool,
    },
    /// Manage sandboxes declaratively from an sbxenv.yaml file
    Env {
        #[command(subcommand)]
        cmd: EnvCmd,
    },
    /// Execute a command inside a sandbox
    Exec(ExecArgs),
    /// Show details for a sandbox
    Inspect {
        sandbox: String,
        #[command(flatten)]
        fmt: FmtArgs,
    },
    /// Manage kit artifacts
    Kit {
        #[command(subcommand)]
        cmd: KitCmd,
    },
    /// Sign in to Docker (not needed by osbx)
    Login {
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Stop running local sandboxes and sign out
    Logout {
        /// Skip confirmation prompt
        #[arg(short, long)]
        yes: bool,
    },
    /// List sandboxes
    #[command(alias = "list")]
    Ls {
        #[command(flatten)]
        fmt: FmtArgs,
        /// Only display sandbox names
        #[arg(short, long)]
        quiet: bool,
    },
    /// Manage MCP servers
    Mcp {
        #[command(subcommand)]
        cmd: McpCmd,
    },
    /// Move a sandbox between local and cloud (cloud only)
    Move(Raw),
    /// Manage sandbox policies
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
    /// Manage sandbox port publishing
    Port {
        #[command(subcommand)]
        cmd: PortCmd,
    },
    /// Remove all stopped sandboxes
    Prune {
        /// List the sandboxes that would be removed without removing them
        #[arg(long)]
        dry_run: bool,
        /// Filter candidates (supported: until=TIMESTAMP)
        #[arg(long)]
        filter: Vec<String>,
        /// Skip confirmation prompts
        #[arg(short, long)]
        force: bool,
        #[command(flatten)]
        fmt: FmtArgs,
    },
    /// Reset all sandboxes and clean up state
    Reset {
        /// Skip confirmation prompt
        #[arg(short, long)]
        force: bool,
        /// Keep stored secrets
        #[arg(long)]
        preserve_secrets: bool,
    },
    /// Remove one or more sandboxes
    #[command(alias = "remove")]
    Rm {
        sandboxes: Vec<String>,
        /// Remove all sandboxes
        #[arg(long, conflicts_with = "sandboxes")]
        all: bool,
        /// Skip confirmation prompts and delete a running sandbox
        #[arg(short, long)]
        force: bool,
        #[command(flatten)]
        fmt: FmtArgs,
    },
    /// Run an agent in a sandbox
    Run(RunArgs),
    /// Manage scheduled cloud sandbox runs (cloud only)
    Schedule(Raw),
    /// Manage stored secrets
    Secret {
        #[command(subcommand)]
        cmd: SecretCmd,
    },
    /// Manage settings
    Settings {
        #[command(subcommand)]
        cmd: SettingsCmd,
    },
    /// Detect host configuration and prepare sandboxes
    Setup {
        #[command(subcommand)]
        cmd: Option<SetupCmd>,
        /// Use copied instead of live bind-mounted workspaces
        #[arg(long)]
        no_bind_mounts: bool,
        /// Don't build the agent image
        #[arg(long)]
        skip_image: bool,
        /// For package-installed gateways: write the drop-in and restart the user service
        #[arg(long)]
        package_gateway: bool,
    },
    /// Manage skills available in sandboxes
    Skills {
        #[command(subcommand)]
        cmd: SkillsCmd,
    },
    /// Stop one or more sandboxes without removing them
    Stop {
        #[arg(required = true)]
        sandboxes: Vec<String>,
        #[command(flatten)]
        fmt: FmtArgs,
    },
    /// Manage sandbox templates
    Template {
        #[command(subcommand)]
        cmd: TemplateCmd,
    },
    /// Show or extend a cloud sandbox's TTL (cloud only)
    Ttl(Raw),
    /// Open the interactive TUI dashboard
    Tui,
    /// Show version information
    Version {
        #[command(flatten)]
        fmt: FmtArgs,
    },
    /// Manage persistent volumes (cloud only)
    Volume(Raw),

    // ------------------------------------------------------- osbx extras
    /// [osbx] Start stopped sandboxes
    Start {
        #[arg(required = true)]
        sandboxes: Vec<String>,
    },
    /// [osbx] Open a login shell in a sandbox
    Shell { sandbox: String },
    /// [osbx] Show sandbox logs
    Logs {
        sandbox: String,
        #[arg(short, long)]
        follow: bool,
    },
    /// [osbx] Move files between the host and a copy-mode workspace
    Sync {
        #[command(subcommand)]
        dir: SyncDir,
    },
    /// [osbx] Inspect host GPUs or smoke-test GPU access in a sandbox
    Gpu {
        #[command(subcommand)]
        cmd: Option<GpuCmd>,
    },
    /// [osbx] Build the embedded CUDA agent image
    Image {
        #[command(subcommand)]
        cmd: ImageCmd,
    },
    /// [osbx] Run a local OpenShell gateway as a Docker container
    Gateway {
        #[command(subcommand)]
        cmd: GatewayCmd,
    },
    /// [osbx] Write the gateway drop-in for package-installed OpenShell
    GatewayConfig {
        #[arg(long)]
        bind_mounts: bool,
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        print: bool,
        #[arg(long)]
        restart: bool,
    },
    /// [osbx] Store an agent's credentials from your environment (same as `secret import`)
    Provider {
        #[command(subcommand)]
        cmd: ProviderCmd,
    },
    /// [osbx] Share a trusted CLIProxyAPI server with a temporary GPU host
    Proxy {
        #[command(subcommand)]
        cmd: ProxyCmd,
    },
    /// [osbx] Print an embedded asset (Dockerfile, policy, gateway config)
    Assets { name: Option<String> },
    /// [osbx] Agent shims: run `claude`/`codex` from other tools (T3 Code, editors) in a sandbox
    Shim {
        #[command(subcommand)]
        cmd: ShimCmd,
    },
    /// Host bridge for a sandbox's kit host capabilities
    #[command(hide = true)]
    Bridge { sandbox: String },
    /// T3 Code MCP filtering proxy (started by the agent shims)
    #[command(hide = true)]
    ShimFilter,
    /// TCP relay used inside sandboxes for kit host ports
    #[command(hide = true)]
    Relay { listen: String, target: String },
    /// Git transport for `--clone` sandbox remotes (used by git, not people)
    #[command(hide = true)]
    GitTransport { sandbox: String, service: String, path: String },
}

#[derive(Subcommand)]
pub enum ProxyCmd {
    /// Serve model requests through a fresh Tailcat address
    Serve {
        /// Use an ephemeral Tailcat tunnel
        #[arg(long, required = true)]
        tailcat: bool,
        /// Keep serving in the background and print the temporary address
        #[arg(short, long)]
        detach: bool,
        /// Use stock CLIProxyAPI on this loopback port instead of the T3 router on 3774
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
        direct_port: Option<u16>,
    },
    /// Stop the detached CLIProxyAPI server and revoke its Tailcat address
    Stop,
    /// Handle one request on stdin/stdout for Tailcat's exec service
    #[command(hide = true)]
    Request {
        #[arg(long)]
        direct_port: Option<u16>,
    },
}

#[derive(Subcommand, Debug)]
pub enum ShimCmd {
    /// Create `claude` and `codex` symlinks to osbx; point a tool's agent binary path at one
    Install {
        /// Directory for the symlinks (default: ~/.local/share/osbx/shims)
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Extra `osbx create` arguments for sandboxes the shims create (e.g. "--gpus all --kit ./mykit")
        #[arg(long, allow_hyphen_values = true, value_delimiter = ' ')]
        create_args: Vec<String>,
        /// Host loopback port the agent may reach, unfiltered, at the same port on its 127.0.0.1
        /// (repeatable)
        #[arg(long)]
        host_port: Vec<u16>,
        /// Give sandboxed agents T3 Code's tools through a filter: read-only tools and tools for
        /// their own thread; starting agents only on --t3-instance providers
        #[arg(long)]
        t3: bool,
        /// T3 Code's server port (default: $T3CODE_PORT or 3773)
        #[arg(long, requires = "t3")]
        t3_port: Option<u16>,
        /// T3 provider instance that runs sandboxed (uses a shim); agents may start agents on it
        /// (repeatable)
        #[arg(long, requires = "t3")]
        t3_instance: Vec<String>,
        /// Also allow this T3 tool (repeatable; `preview_*` allows a prefix)
        #[arg(long, requires = "t3")]
        t3_allow_tool: Vec<String>,
        /// Agents to install shims for (default: all)
        agents: Vec<String>,
    },
    /// Show the shim paths
    Ls {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Remove the shims
    Rm {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

/// Arguments of commands osbx does not implement.
#[derive(Args)]
pub struct Raw {
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum, Debug, Default)]
pub enum ModeArg {
    #[default]
    Auto,
    Mount,
    Copy,
    None,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum, Debug)]
pub enum PullPolicy {
    Always,
    Missing,
    Never,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum, Debug)]
pub enum SkillsMode {
    Off,
    Readonly,
    Readwrite,
}

/// Options shared by `run` and `create`.
#[derive(Args, Clone, Debug, Default)]
pub struct SandboxOpts {
    /// Name for the sandbox (default: <agent>-<workdir>)
    #[arg(long)]
    pub name: Option<String>,
    /// Number of CPUs to allocate (0 = auto)
    #[arg(long, default_value = "0")]
    pub cpus: String,
    /// Memory limit in binary units (e.g., 512m, 8g)
    #[arg(short = 'm', long)]
    pub memory: Option<String>,
    /// Set an environment variable: KEY=VALUE, or a bare KEY from the current environment
    #[arg(short = 'e', long = "env")]
    pub env: Vec<String>,
    /// Read environment variables from a file
    #[arg(long = "env-file")]
    pub env_file: Vec<PathBuf>,
    /// Publish a sandbox port: [[HOST_IP:]HOST_PORT:]SANDBOX_PORT[/PROTOCOL]
    #[arg(short = 'p', long = "publish")]
    pub publish: Vec<String>,
    /// Container image to use for the sandbox
    #[arg(short = 't', long = "template")]
    pub template: Option<String>,
    /// Image pull policy when creating a sandbox
    #[arg(long, value_enum)]
    pub pull: Option<PullPolicy>,
    /// Run the agent on a private in-container clone of the host Git repository
    #[arg(long)]
    pub clone: bool,
    /// Add a per-sandbox network deny rule at creation time
    #[arg(long = "deny-network")]
    pub deny_network: Vec<String>,
    /// Shared skills store mode: off, readonly, or readwrite
    #[arg(long, value_enum)]
    pub skills: Option<SkillsMode>,
    /// MCP server names that form the sandbox's static MCP set
    #[arg(long = "static-mcp", value_delimiter = ',')]
    pub static_mcp: Vec<String>,
    /// Suppress progress output
    #[arg(long)]
    pub no_progress: bool,
    /// Guest kernel page size (ignored: OpenShell sandboxes use the host kernel)
    #[arg(long)]
    pub page_size: Option<String>,
    /// Additional kit reference (a mixin: directory, ZIP, git, or OCI). Repeatable
    #[arg(long)]
    pub kit: Vec<String>,
    /// Value for an argument a kit declares: name=value, or kit.name=value for one kit
    #[arg(long = "kit-arg")]
    pub kit_arg: Vec<String>,
    /// File of name=value kit arguments, one per line; --kit-arg overrides
    #[arg(long = "kit-args-file")]
    pub kit_args_file: Vec<PathBuf>,
    /// Bind a host directory to a kit host-mount path: HOST:SANDBOX_PATH
    #[arg(long)]
    pub mount: Vec<String>,
    /// Cloud only
    #[arg(long = "allow-network", hide = true)]
    pub allow_network: Vec<String>,
    /// Cloud only
    #[arg(long = "image-ref", hide = true)]
    pub image_ref: Option<String>,
    /// Cloud only
    #[arg(long = "on-timeout", hide = true)]
    pub on_timeout: Option<String>,
    /// Cloud only
    #[arg(long, hide = true)]
    pub platform: Option<String>,
    /// Cloud only
    #[arg(long, hide = true)]
    pub ttl: Option<String>,
    /// Cloud only (persistent volume)
    #[arg(short = 'v', long, hide = true)]
    pub volume: Vec<String>,

    // osbx extensions
    /// [osbx] GPUs: all, none, default, a count, or device=0,1 (Docker --gpus syntax)
    #[arg(long)]
    pub gpus: Option<String>,
    /// [osbx] Workspace mode: auto (live mount when the gateway allows it), mount, copy, none
    #[arg(long, value_enum, default_value = "auto")]
    pub workspace_mode: ModeArg,
    /// [osbx] Attach an extra OpenShell provider (repeatable)
    #[arg(long = "provider")]
    pub providers: Vec<String>,
    /// [osbx] Extra sandbox label KEY=VALUE (repeatable)
    #[arg(long = "label")]
    pub labels: Vec<String>,
    /// [osbx] Copy mode: upload git-ignored files too
    #[arg(long)]
    pub no_git_ignore: bool,
    /// [osbx] OpenShell compute driver of the gateway (docker or podman)
    #[arg(long)]
    pub driver: Option<String>,
}

#[derive(Args, Debug)]
pub struct CreateArgs {
    /// Agent, then workspaces: AGENT [PATH[:TARGET][:ro]...]
    #[arg(required = true)]
    pub positional: Vec<String>,
    #[command(flatten)]
    pub opts: SandboxOpts,
}

#[derive(Args, Debug)]
pub struct RunArgs {
    /// [AGENT|SANDBOX] [PATH[:TARGET][:ro]...]
    pub positional: Vec<String>,
    #[command(flatten)]
    pub opts: SandboxOpts,
    /// Start the sandbox and print its name. With --tailcat, also run T3 in the background
    #[arg(short = 'd', long)]
    pub detach: bool,
    /// [osbx] Connect T3 to a trusted CLIProxyAPI server (Tailcat address on stdin)
    #[arg(long)]
    pub tailcat: bool,
    /// Remove the sandbox after the agent session exits
    #[arg(long)]
    pub rm: bool,
    /// Directory to start the agent session in (absolute, or relative to the workspace)
    #[arg(short = 'w', long)]
    pub workdir: Option<String>,
    /// Cloud only
    #[arg(long, hide = true)]
    pub new: bool,
    /// Cloud only
    #[arg(long = "detach-keys", hide = true)]
    pub detach_keys: Option<String>,
    /// [osbx] Keep the agent's own permission prompts
    #[arg(long)]
    pub no_yolo: bool,
    /// Agent arguments, after `--`
    #[arg(last = true)]
    pub agent_args: Vec<String>,
}

#[derive(Args, Debug)]
pub struct ExecArgs {
    /// Set environment variables
    #[arg(short = 'e', long = "env")]
    pub env: Vec<String>,
    /// Read in a file of environment variables
    #[arg(long = "env-file")]
    pub env_file: Vec<PathBuf>,
    /// Keep STDIN open even if not attached
    #[arg(short = 'i', long)]
    pub interactive: bool,
    /// Suppress progress output
    #[arg(long)]
    pub no_progress: bool,
    /// Allocate a pseudo-TTY
    #[arg(short = 't', long)]
    pub tty: bool,
    /// Username or UID (format: <name|uid>[:<group|gid>])
    #[arg(short = 'u', long)]
    pub user: Option<String>,
    /// Working directory inside the container
    #[arg(short = 'w', long)]
    pub workdir: Option<String>,
    /// Not supported for exec sessions
    #[arg(long = "detach-keys", hide = true)]
    pub detach_keys: Option<String>,
    pub sandbox: String,
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Args, Debug, Clone, Default)]
pub struct EnvCommon {
    /// Name for the sandbox, overriding 'name:' in sbxenv.yaml
    #[arg(long)]
    pub name: Option<String>,
    /// Value for an argument the environment file declares, as name=value
    #[arg(long = "env-arg")]
    pub env_arg: Vec<String>,
    /// File of name=value environment arguments, one per line
    #[arg(long = "env-args-file")]
    pub env_args_file: Vec<PathBuf>,
    /// Value for an argument a kit declares, as name=value or kit.name=value
    #[arg(long = "kit-arg")]
    pub kit_arg: Vec<String>,
    /// File of name=value kit arguments, one per line
    #[arg(long = "kit-args-file")]
    pub kit_args_file: Vec<PathBuf>,
    /// Cloud only
    #[arg(long = "on-timeout", hide = true)]
    pub on_timeout: Option<String>,
    /// Cloud only
    #[arg(long, hide = true)]
    pub ttl: Option<String>,
}

#[derive(Subcommand)]
pub enum EnvCmd {
    /// Create a sandbox environment from sbxenv.yaml
    Create {
        paths: Vec<String>,
        #[command(flatten)]
        common: EnvCommon,
        /// Override workspace.clone in sbxenv.yaml
        #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
        clone: Option<bool>,
        /// Apply the environment plan without asking
        #[arg(short, long)]
        force: bool,
        /// Skip host lifecycle commands
        #[arg(long)]
        skip_host_commands: bool,
    },
    /// Execute a command inside a sandbox environment: [PATH... --] COMMAND [ARG...]
    Exec {
        #[command(flatten)]
        common: EnvCommon,
        #[arg(short = 'e', long = "env")]
        env: Vec<String>,
        #[arg(long = "env-file")]
        env_file: Vec<PathBuf>,
        #[arg(short = 'i', long)]
        interactive: bool,
        #[arg(long)]
        no_progress: bool,
        #[arg(short = 't', long)]
        tty: bool,
        #[arg(short = 'u', long)]
        user: Option<String>,
        #[arg(short = 'w', long)]
        workdir: Option<String>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        rest: Vec<String>,
    },
    /// Show what an environment would change outside the sandbox
    Plan {
        paths: Vec<String>,
        #[command(flatten)]
        common: EnvCommon,
        #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
        clone: Option<bool>,
        #[arg(long)]
        skip_host_commands: bool,
    },
    /// Remove a sandbox environment and its scoped resources
    Rm {
        paths: Vec<String>,
        #[command(flatten)]
        common: EnvCommon,
        #[arg(short, long)]
        force: bool,
        /// Also remove this environment's bindings (osbx keeps none)
        #[arg(long)]
        prune_bindings: bool,
        #[arg(long)]
        skip_host_commands: bool,
    },
    /// Create (if needed) and attach to a sandbox environment
    Run {
        paths: Vec<String>,
        #[command(flatten)]
        common: EnvCommon,
        #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
        clone: Option<bool>,
        /// Start without attaching. For T3, run the server in the background and print a pairing link
        #[arg(short = 'd', long)]
        detach: bool,
        /// Connect T3 to a trusted CLIProxyAPI server (Tailcat address on stdin)
        #[arg(long)]
        tailcat: bool,
        /// With -d, also serve T3 over plain HTTP on this host's LAN address, or on IP
        #[arg(long, value_name = "IP", num_args = 0..=1, require_equals = true, requires = "detach")]
        expose: Option<Option<std::net::IpAddr>>,
        #[arg(short, long)]
        force: bool,
        #[arg(long)]
        skip_host_commands: bool,
        /// Arguments after `--` replace the file's cmd
        #[arg(last = true)]
        args: Vec<String>,
    },
}

#[derive(Args, Debug, Clone, Default)]
pub struct KitArgs {
    /// Value for an argument the kit declares, as name=value or kit.name=value
    #[arg(long = "kit-arg")]
    pub kit_arg: Vec<String>,
    /// File of name=value kit arguments, one per line
    #[arg(long = "kit-args-file")]
    pub kit_args_file: Vec<PathBuf>,
}

#[derive(Args, Debug, Clone, Default)]
pub struct VerifyArgs {
    /// Public key for key-based verification (PEM)
    #[arg(long)]
    pub key: Option<String>,
    #[arg(long)]
    pub certificate_identity: Option<String>,
    #[arg(long)]
    pub certificate_identity_regexp: Option<String>,
    #[arg(long)]
    pub certificate_oidc_issuer: Option<String>,
    #[arg(long)]
    pub certificate_oidc_issuer_regexp: Option<String>,
    /// Do not require a Rekor transparency-log entry
    #[arg(long)]
    pub insecure_ignore_tlog: bool,
}

#[derive(Args, Debug, Clone, Default)]
pub struct SignArgs {
    /// OIDC identity token for keyless signing
    #[arg(long)]
    pub identity_token: Option<String>,
    /// File holding the OIDC identity token
    #[arg(long)]
    pub identity_token_file: Option<PathBuf>,
    /// Private key for key-based signing (PEM); omit for keyless signing
    #[arg(long)]
    pub key: Option<String>,
    /// Upload the keyless signature to the Rekor transparency log
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub tlog_upload: bool,
}

#[derive(Subcommand)]
pub enum KitCmd {
    /// Add a mixin to a sandbox (recreates it, keeping its home and workspaces)
    Add {
        sandbox: String,
        reference: String,
        #[command(flatten)]
        args: KitArgs,
    },
    /// Manage the kit builder (the buildx builder and cache kits build with)
    Builder {
        #[command(subcommand)]
        cmd: BuilderCmd,
    },
    /// Show kit artifact details
    Inspect {
        reference: String,
        #[command(flatten)]
        fmt: FmtArgs,
        #[command(flatten)]
        args: KitArgs,
        /// Skip remote sources; local directory or ZIP references only
        #[arg(long)]
        offline: bool,
        /// Merge the kit's extends: parent into the output
        #[arg(long)]
        resolved: bool,
    },
    /// Package a kit directory as a ZIP file
    Pack {
        directory: PathBuf,
        /// Output file path; must end in .zip (default: <name>.zip)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Show the SLSA provenance attached to a kit
    Provenance {
        reference: String,
        #[command(flatten)]
        fmt: FmtArgs,
        #[command(flatten)]
        verify: VerifyArgs,
    },
    /// Pull a kit from an OCI registry
    Pull {
        reference: String,
        /// Also save it to a file
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Build a kit directory and push it to an OCI registry
    Push {
        directory: PathBuf,
        reference: String,
        /// Sign the pushed kit
        #[arg(long)]
        sign: bool,
        #[command(flatten)]
        signing: SignArgs,
    },
    /// Sign a kit artifact (cosign-compatible)
    Sign {
        reference: String,
        #[command(flatten)]
        signing: SignArgs,
    },
    /// Validate a kit artifact
    Validate {
        reference: String,
        #[command(flatten)]
        fmt: FmtArgs,
        #[command(flatten)]
        args: KitArgs,
        #[arg(long)]
        offline: bool,
    },
    /// Verify a kit artifact's signature
    Verify {
        reference: String,
        #[command(flatten)]
        fmt: FmtArgs,
        #[command(flatten)]
        verify: VerifyArgs,
    },
}

#[derive(Subcommand)]
pub enum BuilderCmd {
    /// Show the kit builder status
    Status,
    /// Remove the kit build cache
    Rm {
        #[arg(short, long)]
        force: bool,
    },
    /// Inspect kit build history (docker buildx history)
    History(Raw),
}

#[derive(Subcommand)]
pub enum DaemonCmd {
    /// Show or change the gateway log level
    LogLevel {
        #[command(subcommand)]
        cmd: Option<LogLevelCmd>,
    },
    /// Show the gateway log
    Logs {
        /// Keep printing new lines until interrupted
        #[arg(long)]
        follow: bool,
        /// Number of recent lines to show
        #[arg(short = 'n', long, default_value_t = 100)]
        tail: u32,
    },
    /// Restart the gateway
    Restart,
    /// Start the gateway
    Start {
        /// Run in background (always the case)
        #[arg(short, long)]
        detach: bool,
        /// Initialize the global network policy: allow-all, balanced, or deny-all
        #[arg(long)]
        policy: Option<String>,
    },
    /// Show gateway status
    Status {
        #[command(flatten)]
        fmt: FmtArgs,
    },
    /// Stop the gateway
    Stop,
}

#[derive(Subcommand)]
pub enum LogLevelCmd {
    /// Set a category's log level (target: proxy, general, or all)
    Set { target: String, level: String },
}

#[derive(Subcommand)]
pub enum McpCmd {
    /// Register an MCP server
    Add {
        name: String,
        /// Remote MCP endpoint URL
        #[arg(long, conflicts_with = "command")]
        url: Option<String>,
        /// Executable for a local stdio server
        #[arg(long)]
        command: Option<String>,
        /// Command-line arguments for the command
        #[arg(long, num_args = 1.., allow_hyphen_values = true)]
        args: Vec<String>,
        /// Working directory for a --command server
        #[arg(long)]
        dir: Option<String>,
        /// Custom HTTP header, 'Name: value' (repeatable)
        #[arg(long)]
        header: Vec<String>,
        #[arg(long, hide = true)]
        callback_port: Option<u16>,
        #[arg(long, hide = true)]
        client_id: Option<String>,
        #[arg(long, hide = true)]
        disable_http2: bool,
        #[arg(long, hide = true)]
        local: bool,
        #[arg(long, hide = true)]
        no_scope: bool,
        #[arg(long, hide = true)]
        oauth_authorization_server: Option<String>,
        #[arg(long, hide = true)]
        resource: Option<String>,
        #[arg(long, hide = true)]
        scope: Vec<String>,
        #[arg(long, hide = true)]
        skip_auth: bool,
        #[arg(long, hide = true)]
        skip_ssrf_check: bool,
    },
    /// Authorize MCP servers with OAuth
    #[command(args_conflicts_with_subcommands = true)]
    Auth {
        #[command(subcommand)]
        cmd: Option<McpAuthCmd>,
        /// Server to authorize (default: every registered server that needs it)
        server: Option<String>,
        /// Scope to request (repeatable)
        #[arg(long)]
        scope: Vec<String>,
        /// Request no scopes
        #[arg(long)]
        no_scope: bool,
    },
    /// Show MCP server details
    Inspect {
        name: String,
        #[command(flatten)]
        fmt: FmtArgs,
        #[arg(long)]
        sandbox: Option<String>,
    },
    /// Load a registered MCP server into a sandbox
    Load {
        name: String,
        #[arg(long, required = true)]
        sandbox: String,
    },
    /// List MCP servers
    Ls {
        #[command(flatten)]
        fmt: FmtArgs,
        #[arg(short, long)]
        quiet: bool,
    },
    /// Remove a registered MCP server
    Rm {
        name: String,
        #[arg(short, long)]
        force: bool,
        #[arg(long)]
        registration_only: bool,
        #[arg(long)]
        sandbox: Option<String>,
    },
    /// Unload an MCP server from a sandbox
    Unload {
        name: String,
        #[arg(long, required = true)]
        sandbox: String,
    },
}

#[derive(Subcommand)]
pub enum McpAuthCmd {
    /// Show MCP OAuth credential status
    Status {
        server: Option<String>,
        #[command(flatten)]
        fmt: FmtArgs,
    },
    /// Remove an MCP server's OAuth credential (keeps the registration)
    Rm {
        server: String,
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Args, Clone, Debug, Default)]
pub struct HttpArgs {
    /// Restrict the rule to these HTTP methods (comma-separated); ANY matches all
    #[arg(long)]
    pub method: Option<String>,
    /// Restrict the rule to this HTTP path glob (default /**)
    #[arg(long)]
    pub path: Option<String>,
    /// Require an HTTP query parameter (name=value pattern); repeatable
    #[arg(long)]
    pub query: Vec<String>,
}

#[derive(Subcommand)]
pub enum NetworkOnly {
    /// Network access to hosts
    Network {
        /// Comma-separated hosts, domains, IPs or CIDRs
        resources: String,
        /// Scope the rule to a specific sandbox (default: all sandboxes)
        #[arg(long)]
        sandbox: Option<String>,
        /// Network protocol: tcp or udp; repeat or comma-separate for both
        #[arg(long, value_delimiter = ',')]
        protocol: Vec<String>,
        #[command(flatten)]
        http: HttpArgs,
    },
}

#[derive(Subcommand)]
pub enum PolicyCmd {
    /// Add an allow rule for sandboxes
    Allow {
        #[command(subcommand)]
        what: NetworkOnly,
    },
    /// Review and respond to pending approvals
    Approval {
        #[command(subcommand)]
        cmd: ApprovalCmd,
    },
    /// Check whether policy allows an access request
    Check {
        #[command(subcommand)]
        cmd: CheckCmd,
    },
    /// Add a deny rule for sandboxes
    Deny {
        #[command(subcommand)]
        what: NetworkOnly,
    },
    /// Initialize the global network policy
    Init {
        /// allow-all, balanced or deny-all
        policy: String,
        #[arg(long, hide = true)]
        sandbox: Option<String>,
    },
    /// Show policy or rule details
    Inspect {
        selector: String,
        #[command(flatten)]
        fmt: FmtArgs,
    },
    /// Show sandbox policy logs
    Log {
        sandbox: Option<String>,
        #[command(flatten)]
        fmt: FmtArgs,
        /// Maximum entries in each category (allowed and blocked); 0 shows all
        #[arg(long, default_value_t = 0)]
        limit: usize,
        /// Filter logs by type: all or network
        #[arg(long = "type", default_value = "all")]
        kind: String,
    },
    /// List sandbox policies
    Ls {
        sandbox: Option<String>,
        #[arg(long)]
        created_via: Option<String>,
        #[arg(long)]
        decision: Option<String>,
        #[command(flatten)]
        fmt: FmtArgs,
        #[arg(long)]
        include_inactive: bool,
        #[arg(long)]
        protocol: Option<String>,
        /// Only display rule IDs
        #[arg(short, long)]
        quiet: bool,
        #[arg(long)]
        source: Option<String>,
        #[arg(long = "type", default_value = "all")]
        kind: String,
        /// Show detailed rule-level output with rule IDs and resources
        #[arg(long)]
        wide: bool,
    },
    /// Force an immediate policy refresh (re-applies rules to running sandboxes)
    Refresh,
    /// Reset policies to defaults
    Reset {
        #[arg(short, long)]
        force: bool,
    },
    /// Remove a policy rule
    Rm {
        #[command(subcommand)]
        what: RmNetwork,
    },
    /// [osbx] Print the effective OpenShell policy for a sandbox
    Show { sandbox: String },
}

#[derive(Subcommand)]
pub enum RmNetwork {
    /// Remove a network rule
    Network {
        #[arg(short, long)]
        force: bool,
        /// Remove by rule ID
        #[arg(long)]
        id: Option<String>,
        /// Remove by resource value(s), comma-separated
        #[arg(long)]
        resource: Option<String>,
        /// Scope the removal to a specific sandbox (default: global policy)
        #[arg(long)]
        sandbox: Option<String>,
        #[command(flatten)]
        http: HttpArgs,
    },
}

#[derive(Subcommand)]
pub enum CheckCmd {
    /// Check HTTP access to a URL
    Http {
        url: String,
        #[arg(long)]
        sandbox: Option<String>,
        #[arg(long, default_value = "GET")]
        method: String,
        #[command(flatten)]
        fmt: FmtArgs,
        #[arg(short, long)]
        verbose: bool,
    },
    /// Check network access to a host
    Network {
        target: String,
        #[arg(long)]
        sandbox: Option<String>,
        #[arg(long)]
        protocol: Option<String>,
        #[command(flatten)]
        fmt: FmtArgs,
        #[arg(short, long)]
        verbose: bool,
    },
}

#[derive(Subcommand)]
pub enum ApprovalCmd {
    /// Show a pending approval
    Inspect {
        id: String,
        #[command(flatten)]
        fmt: FmtArgs,
    },
    /// List pending approvals
    Ls {
        #[command(flatten)]
        fmt: FmtArgs,
        #[arg(short, long)]
        quiet: bool,
    },
    /// Respond to a pending approval
    Respond {
        id: String,
        #[arg(long, required = true)]
        option: String,
    },
}

#[derive(Subcommand)]
pub enum PortCmd {
    /// List published ports
    Ls {
        sandbox: String,
        #[command(flatten)]
        fmt: FmtArgs,
    },
    /// Publish ports
    Publish {
        sandbox: String,
        #[arg(required = true)]
        specs: Vec<String>,
        #[command(flatten)]
        fmt: FmtArgs,
    },
    /// Unpublish ports
    Unpublish {
        sandbox: String,
        #[arg(required = true)]
        specs: Vec<String>,
        #[command(flatten)]
        fmt: FmtArgs,
    },
}

#[derive(Subcommand)]
pub enum SecretCmd {
    /// Import secrets detected in host environment variables
    Import {
        service: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(short, long)]
        force: bool,
    },
    /// List stored secrets
    Ls {
        #[arg(long)]
        env_name: Option<String>,
        #[command(flatten)]
        fmt: FmtArgs,
        #[arg(short = 'g', long)]
        global: bool,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        placeholder: Option<String>,
        #[arg(short, long)]
        quiet: bool,
        #[arg(long)]
        sandbox: Option<String>,
        #[arg(long)]
        service: Option<String>,
    },
    /// Remove a secret
    Rm {
        service: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        all_sandboxes: bool,
        #[arg(short, long)]
        force: bool,
        #[arg(long)]
        placeholder: Option<String>,
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        sandbox: Option<String>,
    },
    /// Create or update a secret
    Set {
        service: Option<String>,
        #[arg(long)]
        all_sandboxes: bool,
        #[arg(long)]
        command: Option<String>,
        #[arg(short, long)]
        force: bool,
        #[arg(long)]
        no_verify: bool,
        #[arg(long)]
        oauth: bool,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long = "ref")]
        reference: Option<String>,
        #[arg(long)]
        refresh: Option<String>,
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        registry_auth_endpoint: Option<String>,
        #[arg(long)]
        sandbox: Option<String>,
        #[arg(long)]
        show_error: bool,
        #[arg(short = 't', long)]
        token: Option<String>,
        #[arg(long)]
        username: Option<String>,
    },
    /// Create or update a custom secret
    SetCustom {
        #[arg(long)]
        command: Option<String>,
        #[arg(long)]
        env: Option<String>,
        #[arg(long)]
        format: Option<String>,
        #[arg(long)]
        header: Vec<String>,
        #[arg(long)]
        host: Vec<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        no_verify: bool,
        #[arg(long)]
        placeholder: Option<String>,
        #[arg(long = "ref")]
        reference: Option<String>,
        #[arg(long)]
        refresh: Option<String>,
        #[arg(long)]
        sandbox: Option<String>,
        #[arg(long)]
        show_error: bool,
        #[arg(short = 't', long)]
        token: Option<String>,
        #[arg(long)]
        value: Option<String>,
        #[arg(long)]
        value_stdin: bool,
    },
}

#[derive(Subcommand)]
pub enum SettingsCmd {
    /// Get the value of a setting
    Get {
        key: String,
        #[command(flatten)]
        fmt: FmtArgs,
    },
    /// List settings
    Ls {
        #[command(flatten)]
        fmt: FmtArgs,
        #[arg(long)]
        no_trunc: bool,
        #[arg(short, long)]
        quiet: bool,
    },
    /// Set a setting override
    Set { key: String, value: String },
    /// Remove a setting override
    Unset { key: String },
}

#[derive(Subcommand)]
pub enum SetupCmd {
    /// Set up SSH client config for the sandbox endpoint
    Ssh {
        #[command(subcommand)]
        cmd: Option<SshCmd>,
        /// ssh_config Host pattern to write
        #[arg(long, default_value = "*.sbx")]
        alias: String,
        #[arg(long, hide = true)]
        auto_create: bool,
    },
}

#[derive(Subcommand)]
pub enum SshCmd {
    /// Remove SSH config; keep sandboxes
    Remove,
}

#[derive(Subcommand)]
pub enum SkillsCmd {
    /// Add skills from a Git repository
    Add {
        repository: String,
        #[arg(short, long)]
        force: bool,
        #[arg(short, long, value_delimiter = ',')]
        skill: Vec<String>,
    },
    /// Import skills from supported agent directories
    Import {
        #[arg(long)]
        dry_run: bool,
        #[arg(short, long)]
        force: bool,
        #[arg(short, long)]
        verbose: bool,
    },
    /// List installed skills
    Ls {
        #[command(flatten)]
        fmt: FmtArgs,
        #[arg(short, long)]
        quiet: bool,
    },
    /// Remove installed skills
    Rm {
        #[arg(required = true)]
        skills: Vec<String>,
        #[arg(short, long)]
        force: bool,
    },
    /// Update skills added from repositories
    Update { skills: Vec<String> },
}

#[derive(Subcommand)]
pub enum TemplateCmd {
    /// Show template details (cloud only)
    Inspect(Raw),
    /// Load an image from a tar file
    Load {
        file: PathBuf,
        #[arg(long, hide = true)]
        capture_mode: Option<String>,
        #[arg(long, hide = true)]
        cpus: Option<String>,
        #[arg(long, hide = true)]
        description: Option<String>,
        #[arg(long, hide = true)]
        memory_mib: Option<String>,
    },
    /// List template images
    Ls {
        #[arg(short, long)]
        all: bool,
        #[arg(long)]
        digests: bool,
        #[command(flatten)]
        fmt: FmtArgs,
        #[arg(long)]
        no_trunc: bool,
        #[arg(short, long)]
        quiet: bool,
    },
    /// Remove unused template images
    Prune {
        #[arg(short, long)]
        all: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        filter: Vec<String>,
        #[arg(short, long)]
        force: bool,
        #[command(flatten)]
        fmt: FmtArgs,
    },
    /// Remove a template image
    Rm {
        reference: String,
        #[arg(short, long)]
        force: bool,
        #[command(flatten)]
        fmt: FmtArgs,
    },
    /// Save a snapshot of the sandbox as a template
    Save {
        sandbox: String,
        tag: String,
        /// Also export the image to a tar file
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long, hide = true)]
        capture_mode: Option<String>,
        #[arg(long, hide = true)]
        description: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum SyncDir {
    /// Copy sandbox workspace changes to the host (merge, never deletes)
    Pull {
        sandbox: String,
        /// Local destination directory (default: original workspace, use . for the current directory)
        destination: Option<PathBuf>,
        /// Also copy .git
        #[arg(long)]
        with_git: bool,
        /// Include Git-ignored files such as build outputs
        #[arg(long)]
        no_git_ignore: bool,
        /// Exclude a tar pattern before transfer, e.g. --exclude target (repeatable)
        #[arg(long, value_name = "PATTERN")]
        exclude: Vec<String>,
    },
    /// Upload host workspace changes into the sandbox
    Push {
        sandbox: String,
        #[arg(long)]
        no_git_ignore: bool,
        #[arg(long)]
        no_git: bool,
    },
}

#[derive(Subcommand)]
pub enum GpuCmd {
    /// List host GPUs and CDI device names (default)
    Ls,
    /// Run nvidia-smi in a throwaway GPU sandbox
    Test {
        #[arg(long)]
        gpus: Option<String>,
        #[arg(short = 't', long = "template")]
        template: Option<String>,
    },
}

#[derive(Args)]
pub struct ImageOpts {
    #[arg(long)]
    pub tag: Option<String>,
    #[arg(long)]
    pub driver: Option<String>,
    /// Workload UID (default: yours, so bind-mounted files keep ownership)
    #[arg(long)]
    pub uid: Option<u32>,
    #[arg(long)]
    pub gid: Option<u32>,
    /// Base image, e.g. nvidia/cuda:12.6.3-cudnn-runtime-ubuntu24.04
    #[arg(long)]
    pub cuda_image: Option<String>,
    #[arg(long)]
    pub no_cache: bool,
    #[arg(long)]
    pub pull: bool,
    /// [osbx] mise config to provision into the image (repeatable): its
    /// [bootstrap] packages, apt sources and files, and its [tools]. Files in
    /// ~/.config/osbx/image/mise/*.toml are always included
    #[arg(long, value_name = "FILE")]
    pub mise_config: Vec<PathBuf>,
}

#[derive(Subcommand)]
pub enum ImageCmd {
    /// Build the image from the embedded Dockerfile
    Build {
        #[command(flatten)]
        opts: ImageOpts,
    },
}

#[derive(Subcommand)]
pub enum GatewayCmd {
    /// Start (or restart) the gateway container and select it
    Up {
        #[arg(long, default_value = crate::gateway::DEFAULT_IMAGE)]
        image: String,
        #[arg(long)]
        port: Option<u16>,
        /// Copy workspaces instead of bind-mounting them live
        #[arg(long)]
        no_bind_mounts: bool,
        /// Deprecated: bind mounts are on by default
        #[arg(long, hide = true)]
        bind_mounts: bool,
        /// Host directory that may be bind-mounted (repeatable; default $HOME)
        #[arg(long)]
        share: Vec<PathBuf>,
    },
    /// Stop and remove the gateway container (state is kept)
    Down,
    /// Show the gateway container and OpenShell status
    Status,
}

#[derive(Subcommand)]
pub enum ProviderCmd {
    /// Store the credentials an agent needs from your environment
    Setup { agent: String },
}
